package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

func statsRow(bucket int64, app, host string, requests int64, tdigest, hll []byte) StatsRow {
	return StatsRow{Bucket: bucket, App: app, Host: host, Requests: requests, BytesIn: 10, BytesOut: 20, S2xx: requests,
		LatencyTDigest: tdigest, UniquesHLL: hll}
}

func pathRow(bucket int64, app, path string, requests int64) PathRow {
	return PathRow{Bucket: bucket, App: app, Path: path, Requests: requests, BytesOut: 20, S4xx: 2, S5xx: 1, LatencyTDigest: []byte{1}}
}

func breakdownRow(bucket int64, app, dim, value string, requests int64) BreakdownRow {
	return BreakdownRow{Bucket: bucket, App: app, Dimension: dim, Value: value, Requests: requests, BytesOut: 20}
}

func analyticsStore(t *testing.T) *AnalyticsStore {
	t.Helper()
	s := must(OpenAnalyticsInMemory())
	t.Cleanup(func() { s.Close() })
	return s
}

// execForTest runs sql on the writer connection, to inject a failure into a
// transaction.
func (s *AnalyticsStore) execForTest(query string) error {
	return s.withConn(func(c *sql.Conn) error {
		_, err := exec(c, query)
		return err
	})
}

const (
	hourMs = int64(3_600_000)
	dayMs2 = int64(86_400_000)
)

// The automatic checkpoint stays on (1000 pages) and auto_vacuum=INCREMENTAL
// (reported as 2) takes effect on the writer.
func TestWriterPragmasTakeEffect(t *testing.T) {
	s := analyticsStore(t)
	var autocheckpoint, autoVacuum, busy int64
	ok(t, s.withConn(func(c *sql.Conn) error {
		if err := queryRow(c, "PRAGMA wal_autocheckpoint", nil, &autocheckpoint); err != nil {
			return err
		}
		if err := queryRow(c, "PRAGMA busy_timeout", nil, &busy); err != nil {
			return err
		}
		return queryRow(c, "PRAGMA auto_vacuum", nil, &autoVacuum)
	}))
	if autocheckpoint != 1000 {
		t.Fatalf("wal_autocheckpoint %d: automatic checkpointing must stay on", autocheckpoint)
	}
	if autoVacuum != 2 {
		t.Fatalf("auto_vacuum %d, want 2 (INCREMENTAL)", autoVacuum)
	}
	if busy != 5000 {
		t.Fatalf("busy_timeout %d", busy)
	}
}

// The automatic checkpoint reuses the -wal file but never shrinks it;
// Checkpoint truncates it to zero.
func TestCheckpointTruncatesTheWal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "analytics.sqlite")
	wal := path + "-wal"
	s := must(OpenAnalytics(path))
	defer s.Close()
	for b := int64(0); b < 50; b++ {
		ok(t, s.FlushWindow([]StatsRow{statsRow(b*60_000, "a", "h", 1, []byte{1, 2}, []byte{3, 4})}, nil, nil))
	}
	if st, err := os.Stat(wal); err != nil || st.Size() == 0 {
		t.Fatalf("writes must leave a non-empty WAL: %v", err)
	}
	ok(t, s.Checkpoint())
	if st := must(os.Stat(wal)); st.Size() != 0 {
		t.Fatalf("wal_checkpoint(TRUNCATE) left %d bytes", st.Size())
	}
}

func TestFlushAndReadBack(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow([]StatsRow{statsRow(60_000, "a", "h", 5, []byte{1, 2}, []byte{3, 4})}, nil, nil))
	got := must(s.StatsRange(TierM1, "a", 0, 120_000))
	if len(got) != 1 || got[0].Requests != 5 || !slices.Equal(got[0].LatencyTDigest, []byte{1, 2}) {
		t.Fatalf("%+v", got)
	}
}

// Two flushes of the same (bucket, app, host) sum the counters and replace
// the sketch blobs.
func TestUpsertAccumulatesOnConflict(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow([]StatsRow{statsRow(60_000, "a", "h", 5, []byte{1, 2}, []byte{9, 9})}, nil, nil))
	ok(t, s.FlushWindow([]StatsRow{statsRow(60_000, "a", "h", 3, []byte{7, 8}, []byte{10, 10})}, nil, nil))
	got := must(s.StatsRange(TierM1, "a", 0, 120_000))
	if len(got) != 1 {
		t.Fatalf("same key must upsert in place: %+v", got)
	}
	r := got[0]
	if r.Requests != 8 || r.BytesIn != 20 || r.BytesOut != 40 || r.S2xx != 8 ||
		!slices.Equal(r.LatencyTDigest, []byte{7, 8}) || !slices.Equal(r.UniquesHLL, []byte{10, 10}) {
		t.Fatalf("%+v", r)
	}
}

func TestAppsListsDistinct(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow([]StatsRow{
		statsRow(60_000, "a", "h1", 1, nil, nil),
		statsRow(60_000, "a", "h2", 1, nil, nil),
		statsRow(60_000, "b", "h1", 1, nil, nil),
		statsRow(120_000, "a", "h1", 1, nil, nil),
	}, nil, nil))
	if apps := must(s.Apps()); !reflect.DeepEqual(apps, []string{"a", "b"}) {
		t.Fatalf("%v", apps)
	}
}

// An app whose 1m rows compaction consumed is still listed from the coarser
// tiers.
func TestAppsListsAppsWhoseDataOnlySurvivesInTheCoarseTiers(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow([]StatsRow{statsRow(60_000, "recent", "h1", 1, nil, nil)}, nil, nil))
	ok(t, s.WriteRows(TierH1, []StatsRow{statsRow(3_600_000, "hourly-only", "h1", 1, nil, nil)}, nil, nil))
	ok(t, s.WriteRows(TierD1, []StatsRow{statsRow(86_400_000, "daily-only", "h1", 1, nil, nil)}, nil, nil))
	if apps := must(s.Apps()); !reflect.DeepEqual(apps, []string{"daily-only", "hourly-only", "recent"}) {
		t.Fatalf("%v", apps)
	}
}

func TestApplyMigratesExistingPathTablesAndDropsIncompleteHistory(t *testing.T) {
	db := rawDB(t, ":memory:")
	for _, sfx := range []string{"1m", "1h", "1d"} {
		_, err := db.Exec(fmt.Sprintf(`CREATE TABLE traffic_paths_%[1]s (
                bucket INTEGER NOT NULL,
                app TEXT NOT NULL,
                path TEXT NOT NULL,
                requests INTEGER NOT NULL,
                bytes_out INTEGER NOT NULL,
                latency_tdigest BLOB NOT NULL,
                PRIMARY KEY (bucket, app, path)
            ) STRICT;
            INSERT INTO traffic_paths_%[1]s
                (bucket, app, path, requests, bytes_out, latency_tdigest)
            VALUES (60000, 'app', '/legacy', 7, 70, X'');`, sfx))
		ok(t, err)
	}
	ok(t, applyTrafficSchema(db))
	for _, sfx := range []string{"1m", "1h", "1d"} {
		var n int64
		ok(t, db.QueryRow("SELECT COUNT(*) FROM traffic_paths_"+sfx).Scan(&n))
		if n != 0 {
			t.Fatalf("%s kept %d legacy rows", sfx, n)
		}
		_, err := db.Exec(fmt.Sprintf(`INSERT INTO traffic_paths_%s
                    (bucket, app, path, requests, bytes_out, s4xx, s5xx, latency_tdigest)
                 VALUES (120000, 'app', '/new', 3, 30, 1, 1, X'')`, sfx))
		ok(t, err)
	}
}

// FlushWindow and WriteRows(TierM1) write the same rows to the same tier and
// both upsert-accumulate.
func TestWriteRowsM1MatchesFlushWindow(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow(
		[]StatsRow{statsRow(60_000, "a", "h", 5, []byte{1, 2}, []byte{3, 4})},
		[]PathRow{pathRow(60_000, "a", "/x", 5)},
		[]BreakdownRow{breakdownRow(60_000, "a", "country", "US", 5)}))
	ok(t, s.WriteRows(TierM1,
		[]StatsRow{statsRow(60_000, "a", "h", 3, []byte{7, 8}, []byte{9, 9})},
		[]PathRow{pathRow(60_000, "a", "/x", 3)},
		[]BreakdownRow{breakdownRow(60_000, "a", "country", "US", 3)}))

	stats := must(s.StatsRange(TierM1, "a", 0, 120_000))
	if len(stats) != 1 || stats[0].Requests != 8 || !slices.Equal(stats[0].LatencyTDigest, []byte{7, 8}) {
		t.Fatalf("%+v", stats)
	}
	paths := must(s.PathsRange(TierM1, "a", 0, 120_000, 10))
	if len(paths) != 1 || paths[0].Requests != 8 || paths[0].S4xx != 4 || paths[0].S5xx != 2 {
		t.Fatalf("%+v", paths)
	}
	bd := must(s.BreakdownRange(TierM1, "a", "country", 0, 120_000, 10))
	if len(bd) != 1 || bd[0].Requests != 8 {
		t.Fatalf("%+v", bd)
	}
}

func TestWriteRowsTargetsTheRequestedTier(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.WriteRows(TierH1,
		[]StatsRow{statsRow(hourMs, "a", "h", 7, nil, nil)},
		[]PathRow{pathRow(hourMs, "a", "/x", 7)},
		[]BreakdownRow{breakdownRow(hourMs, "a", "country", "US", 7)}))
	counts := []int{
		len(must(s.StatsRange(TierH1, "a", 0, maxI64))),
		len(must(s.StatsRange(TierM1, "a", 0, maxI64))),
		len(must(s.PathsRange(TierH1, "a", 0, maxI64, 10))),
		len(must(s.PathsRange(TierM1, "a", 0, maxI64, 10))),
		len(must(s.BreakdownRange(TierH1, "a", "country", 0, maxI64, 10))),
		len(must(s.BreakdownRange(TierM1, "a", "country", 0, maxI64, 10))),
	}
	if !reflect.DeepEqual(counts, []int{1, 0, 1, 0, 1, 0}) {
		t.Fatalf("%v", counts)
	}
}

// The RowsBetween reads span all apps and honor the half-open window.
func TestRowsBetweenSpansAllAppsAndHonorsBounds(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow(
		[]StatsRow{statsRow(100, "a", "h", 1, nil, nil), statsRow(200, "b", "h", 1, nil, nil), statsRow(300, "c", "h", 1, nil, nil)},
		[]PathRow{pathRow(100, "a", "/x", 1), pathRow(200, "b", "/y", 1), pathRow(300, "c", "/z", 1)},
		[]BreakdownRow{breakdownRow(100, "a", "country", "US", 1), breakdownRow(200, "b", "country", "DE", 1), breakdownRow(300, "c", "country", "FR", 1)}))

	var apps []string
	for _, r := range must(s.StatsRowsBetween(TierM1, minI64, 300)) {
		apps = append(apps, r.App)
	}
	if !reflect.DeepEqual(apps, []string{"a", "b"}) {
		t.Fatalf("%v", apps)
	}
	if n := len(must(s.PathsRowsBetween(TierM1, minI64, 300))); n != 2 {
		t.Fatalf("paths %d", n)
	}
	if n := len(must(s.BreakdownRowsBetween(TierM1, minI64, 300))); n != 2 {
		t.Fatalf("breakdown %d", n)
	}
	if n := len(must(s.StatsRowsBetween(TierM1, minI64, maxI64))); n != 3 {
		t.Fatalf("all %d", n)
	}
}

func TestDeleteBeforeRemovesOnlyStrictlyOlderRows(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow(
		[]StatsRow{statsRow(100, "a", "h", 1, nil, nil), statsRow(200, "a", "h", 1, nil, nil), statsRow(300, "a", "h", 1, nil, nil)},
		[]PathRow{pathRow(100, "a", "/x", 1), pathRow(200, "a", "/x", 1), pathRow(300, "a", "/x", 1)},
		[]BreakdownRow{breakdownRow(100, "a", "country", "US", 1), breakdownRow(200, "a", "country", "US", 1), breakdownRow(300, "a", "country", "US", 1)}))

	if n := must(s.DeleteBefore(TierM1, 200)); n != 3 {
		t.Fatalf("deleted %d", n)
	}
	var buckets []int64
	for _, r := range must(s.StatsRowsBetween(TierM1, minI64, maxI64)) {
		buckets = append(buckets, r.Bucket)
	}
	if !reflect.DeepEqual(buckets, []int64{200, 300}) {
		t.Fatalf("the row at the cutoff must survive: %v", buckets)
	}
	if n := len(must(s.PathsRowsBetween(TierM1, minI64, maxI64))); n != 2 {
		t.Fatalf("paths %d", n)
	}
	if n := len(must(s.BreakdownRowsBetween(TierM1, minI64, maxI64))); n != 2 {
		t.Fatalf("breakdown %d", n)
	}
}

func TestDeleteBeforeIsTierScoped(t *testing.T) {
	s := analyticsStore(t)
	for _, tier := range tiers {
		ok(t, s.WriteRows(tier, []StatsRow{statsRow(100, "a", "h", 1, nil, nil)}, []PathRow{pathRow(100, "a", "/x", 1)},
			[]BreakdownRow{breakdownRow(100, "a", "country", "US", 1)}))
	}
	if n := must(s.DeleteBefore(TierM1, 200)); n != 3 {
		t.Fatalf("deleted %d", n)
	}
	counts := []int{
		len(must(s.StatsRowsBetween(TierM1, minI64, maxI64))),
		len(must(s.StatsRowsBetween(TierH1, minI64, maxI64))),
		len(must(s.StatsRowsBetween(TierD1, minI64, maxI64))),
	}
	if !reflect.DeepEqual(counts, []int{0, 1, 1}) {
		t.Fatalf("%v", counts)
	}
}

func TestRetentionAppliesPerTierCutoffs(t *testing.T) {
	s := analyticsStore(t)
	now := 1_000 * dayMs2
	ok(t, s.WriteRows(TierM1,
		[]StatsRow{statsRow(now-47*hourMs, "a", "h", 1, nil, nil), statsRow(now-49*hourMs, "a", "h", 1, nil, nil)},
		[]PathRow{pathRow(now-47*hourMs, "a", "/x", 1), pathRow(now-49*hourMs, "a", "/x", 1)}, nil))
	ok(t, s.WriteRows(TierH1,
		[]StatsRow{statsRow(now-29*dayMs2, "a", "h", 1, nil, nil), statsRow(now-31*dayMs2, "a", "h", 1, nil, nil)}, nil, nil))
	ok(t, s.WriteRows(TierD1,
		[]StatsRow{statsRow(now-394*dayMs2, "a", "h", 1, nil, nil), statsRow(now-396*dayMs2, "a", "h", 1, nil, nil)}, nil,
		[]BreakdownRow{breakdownRow(now-396*dayMs2, "a", "country", "US", 1)}))

	if n := must(s.Retention(now, 48, 30, 395)); n != 5 {
		t.Fatalf("1m: 1 stats + 1 paths, 1h: 1 stats, 1d: 1 stats + 1 breakdown; got %d", n)
	}
	m1 := must(s.StatsRowsBetween(TierM1, minI64, maxI64))
	if len(m1) != 1 || m1[0].Bucket != now-47*hourMs {
		t.Fatalf("%+v", m1)
	}
	if n := len(must(s.PathsRowsBetween(TierM1, minI64, maxI64))); n != 1 {
		t.Fatalf("paths %d", n)
	}
	h1 := must(s.StatsRowsBetween(TierH1, minI64, maxI64))
	if len(h1) != 1 || h1[0].Bucket != now-29*dayMs2 {
		t.Fatalf("%+v", h1)
	}
	d1 := must(s.StatsRowsBetween(TierD1, minI64, maxI64))
	if len(d1) != 1 || d1[0].Bucket != now-394*dayMs2 {
		t.Fatalf("%+v", d1)
	}
	if n := len(must(s.BreakdownRowsBetween(TierD1, minI64, maxI64))); n != 0 {
		t.Fatalf("breakdown %d", n)
	}
}

// A window wide enough to predate the epoch saturates instead of wrapping
// into a cutoff that deletes everything.
func TestRetentionSaturatesInsteadOfOverflowing(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.WriteRows(TierD1, []StatsRow{statsRow(0, "a", "h", 1, nil, nil)}, nil, nil))
	const u32max = ^uint32(0)
	if n := must(s.Retention(minI64+1, u32max, u32max, u32max)); n != 0 {
		t.Fatalf("deleted %d", n)
	}
	if n := len(must(s.StatsRowsBetween(TierD1, minI64, maxI64))); n != 1 {
		t.Fatalf("%d", n)
	}
}

func TestCompactWindowReadsMergesWritesAndDeletes(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow(
		[]StatsRow{statsRow(hourMs, "a", "h", 2, []byte{1}, []byte{2}), statsRow(hourMs+60_000, "a", "h", 3, []byte{3}, []byte{4})},
		[]PathRow{pathRow(hourMs, "a", "/x", 4)},
		[]BreakdownRow{breakdownRow(hourMs, "a", "country", "US", 6)}))

	written := must(s.CompactWindow(TierM1, TierH1, hourMs, 2*hourMs, func(src, dst TierRows) TierRows {
		if len(src.Stats) != 2 || len(src.Paths) != 1 || len(src.Breakdown) != 1 || src.Len() != 4 {
			t.Errorf("callback sees the finer rows: %+v", src)
		}
		if !dst.IsEmpty() {
			t.Errorf("nothing in the coarse bucket yet: %+v", dst)
		}
		return TierRows{Stats: []StatsRow{statsRow(hourMs, "a", "h", 5, []byte{9}, []byte{9})}, Paths: src.Paths, Breakdown: src.Breakdown}
	}))
	if written != 3 {
		t.Fatalf("written %d", written)
	}
	h1 := must(s.StatsRowsBetween(TierH1, minI64, maxI64))
	if len(h1) != 1 || h1[0].Requests != 5 {
		t.Fatalf("%+v", h1)
	}
	if len(must(s.StatsRowsBetween(TierM1, minI64, maxI64)))+len(must(s.PathsRowsBetween(TierM1, minI64, maxI64)))+
		len(must(s.BreakdownRowsBetween(TierM1, minI64, maxI64))) != 0 {
		t.Fatal("consumed finer rows are deleted in the same transaction")
	}
}

// The delete is window-scoped: older and newer buckets wait for their own
// passes.
func TestCompactWindowDeletesOnlyItsOwnWindow(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow([]StatsRow{
		statsRow(0, "a", "h", 1, nil, nil), statsRow(hourMs, "a", "h", 2, nil, nil), statsRow(2*hourMs, "a", "h", 4, nil, nil),
	}, nil, nil))
	must(s.CompactWindow(TierM1, TierH1, hourMs, 2*hourMs, func(src, _ TierRows) TierRows {
		return TierRows{Stats: src.Stats}
	}))
	var left []int64
	for _, r := range must(s.StatsRowsBetween(TierM1, minI64, maxI64)) {
		left = append(left, r.Bucket)
	}
	if !reflect.DeepEqual(left, []int64{0, 2 * hourMs}) {
		t.Fatalf("%v", left)
	}
}

func TestCompactWindowOnAnEmptyWindowIsANoop(t *testing.T) {
	s := analyticsStore(t)
	written := must(s.CompactWindow(TierM1, TierH1, 0, hourMs, func(_, _ TierRows) TierRows {
		t.Fatal("merge must not run for an empty window")
		return TierRows{}
	}))
	if written != 0 || len(must(s.StatsRowsBetween(TierH1, minI64, maxI64))) != 0 {
		t.Fatalf("written %d", written)
	}
}

// A BEFORE DELETE trigger that raises fails the delete half of CompactWindow
// after the coarse rows were inserted; the whole transaction must roll back.
func TestCompactWindowRollsBackTheWriteWhenTheDeleteFails(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow([]StatsRow{statsRow(hourMs, "a", "h", 5, []byte{1}, []byte{2})},
		[]PathRow{pathRow(hourMs, "a", "/x", 5)}, []BreakdownRow{breakdownRow(hourMs, "a", "country", "US", 5)}))
	ok(t, s.execForTest(`CREATE TRIGGER boom BEFORE DELETE ON traffic_stats_1m
         BEGIN SELECT RAISE(ABORT, 'simulated crash'); END;`))

	passThrough := func(src, _ TierRows) TierRows { return src }
	_, err := s.CompactWindow(TierM1, TierH1, hourMs, 2*hourMs, passThrough)
	if err == nil || !strings.Contains(err.Error(), "simulated crash") {
		t.Fatalf("expected the injected failure, got %v", err)
	}
	if len(must(s.StatsRowsBetween(TierH1, minI64, maxI64)))+len(must(s.PathsRowsBetween(TierH1, minI64, maxI64)))+
		len(must(s.BreakdownRowsBetween(TierH1, minI64, maxI64))) != 0 {
		t.Fatal("the coarse write must roll back with the failed delete")
	}
	if n := len(must(s.StatsRowsBetween(TierM1, minI64, maxI64))); n != 1 {
		t.Fatalf("the finer rows survive for the retry: %d", n)
	}

	ok(t, s.execForTest("DROP TRIGGER boom"))
	must(s.CompactWindow(TierM1, TierH1, hourMs, 2*hourMs, passThrough))
	h1 := must(s.StatsRowsBetween(TierH1, minI64, maxI64))
	if len(h1) != 1 || h1[0].Requests != 5 {
		t.Fatalf("retry recomputes, it does not add: %+v", h1)
	}
}

func TestDistinctBucketsBeforeUnionsAllThreeTables(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow(
		[]StatsRow{statsRow(100, "a", "h", 1, nil, nil), statsRow(100, "b", "h", 1, nil, nil), statsRow(300, "a", "h", 1, nil, nil)},
		[]PathRow{pathRow(200, "a", "/x", 1)}, []BreakdownRow{breakdownRow(400, "a", "country", "US", 1)}))
	if got := must(s.DistinctBucketsBefore(TierM1, 400)); !reflect.DeepEqual(got, []int64{100, 200, 300}) {
		t.Fatalf("%v", got)
	}
	if got := must(s.DistinctBucketsBefore(TierM1, maxI64)); !reflect.DeepEqual(got, []int64{100, 200, 300, 400}) {
		t.Fatalf("%v", got)
	}
	if got := must(s.DistinctBucketsBefore(TierH1, maxI64)); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestPathsAndBreakdownFlushAndRange(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow(nil, []PathRow{pathRow(60_000, "a", "/x", 2)}, []BreakdownRow{breakdownRow(60_000, "a", "country", "US", 2)}))
	paths := must(s.PathsRange(TierM1, "a", 0, 120_000, 10))
	if len(paths) != 1 || paths[0].Path != "/x" {
		t.Fatalf("%+v", paths)
	}
	bd := must(s.BreakdownRange(TierM1, "a", "country", 0, 120_000, 10))
	if len(bd) != 1 || bd[0].Value != "US" {
		t.Fatalf("%+v", bd)
	}
}

// resourceKeys are keys a resource filter must select (u, u-...) and keys it
// must not.
var resourceKeys = []struct {
	key   string
	match bool
}{
	{"u", true}, {"u-web", true}, {"u-pr-12", true}, {"u-12-web", true}, {"u-", true},
	{"ux", false}, {"ux-web", false}, {"u.", false}, {"u,", false}, {"v-web", false},
}

func seedKeys(t *testing.T, s *AnalyticsStore, tier Tier, keys []string) {
	t.Helper()
	var stats []StatsRow
	var paths []PathRow
	var bd []BreakdownRow
	for _, k := range keys {
		stats = append(stats, statsRow(60_000, k, "h", 1, nil, nil))
		paths = append(paths, pathRow(60_000, k, "/", 1))
		bd = append(bd, breakdownRow(60_000, k, "country", "US", 1))
	}
	ok(t, s.WriteRows(tier, stats, paths, bd))
}

func appsOf[T any](rows []T, app func(T) string) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, app(r))
	}
	sort.Strings(out)
	return out
}

func TestResourceFilterSelectsTheUuidAndItsDashKeysOnly(t *testing.T) {
	s := analyticsStore(t)
	var keys, want []string
	for _, k := range resourceKeys {
		keys = append(keys, k.key)
		if k.match {
			want = append(want, k.key)
		}
	}
	sort.Strings(want)
	for _, tier := range tiers {
		seedKeys(t, s, tier, keys)
		f := ResourceApp("u")
		if got := appsOf(must(s.StatsFor(tier, f, 0, maxI64)), func(r StatsRow) string { return r.App }); !reflect.DeepEqual(got, want) {
			t.Fatalf("%v stats %v", tier, got)
		}
		if got := appsOf(must(s.PathsFor(tier, f, 0, maxI64, 100)), func(r PathRow) string { return r.App }); !reflect.DeepEqual(got, want) {
			t.Fatalf("%v paths %v", tier, got)
		}
		if got := appsOf(must(s.BreakdownFor(tier, f, "country", 0, maxI64, 100)), func(r BreakdownRow) string { return r.App }); !reflect.DeepEqual(got, want) {
			t.Fatalf("%v breakdown %v", tier, got)
		}
	}
}

func TestExactFilterSelectsOneKey(t *testing.T) {
	s := analyticsStore(t)
	var keys []string
	for _, k := range resourceKeys {
		keys = append(keys, k.key)
	}
	seedKeys(t, s, TierM1, keys)
	got := must(s.StatsRange(TierM1, "u", 0, maxI64))
	if len(got) != 1 || got[0].App != "u" {
		t.Fatalf("%+v", got)
	}
	if n := len(must(s.PathsRange(TierM1, "u", 0, maxI64, 100))); n != 1 {
		t.Fatalf("paths %d", n)
	}
	if n := len(must(s.BreakdownRange(TierM1, "u", "country", 0, maxI64, 100))); n != 1 {
		t.Fatalf("breakdown %d", n)
	}
}

// The resource filter is a byte range, not a LIKE pattern.
func TestResourceFilterTreatsLikeWildcardsAsLiterals(t *testing.T) {
	s := analyticsStore(t)
	seedKeys(t, s, TierM1, []string{"a%", "a%-web", "ab", "ab-web", "a_-web", `a\-web`, "abc-web"})
	apps := func(uuid string) []string {
		return appsOf(must(s.StatsFor(TierM1, ResourceApp(uuid), 0, maxI64)), func(r StatsRow) string { return r.App })
	}
	for uuid, want := range map[string][]string{
		"a%": {"a%", "a%-web"},
		"a_": {"a_-web"},
		`a\`: {`a\-web`},
		"a":  {},
		"ab": {"ab", "ab-web"},
	} {
		if got := apps(uuid); !reflect.DeepEqual(got, want) {
			t.Fatalf("%q: %v, want %v", uuid, got, want)
		}
	}
}

func TestResourceFilterRespectsTheBucketWindow(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow([]StatsRow{
		statsRow(0, "u", "h", 1, nil, nil), statsRow(60_000, "u-web", "h", 2, nil, nil), statsRow(120_000, "u-web", "h", 4, nil, nil),
	}, nil, nil))
	got := must(s.StatsFor(TierM1, ResourceApp("u"), 60_000, 120_000))
	if len(got) != 1 || got[0].Requests != 2 {
		t.Fatalf("%+v", got)
	}
}

func queryPlan(t *testing.T, s *AnalyticsStore, query string, params int) string {
	t.Helper()
	args := make([]any, params)
	for i := range args {
		args[i] = int64(0)
	}
	var details []string
	ok(t, s.withReader(func(c *sql.Conn) error {
		var err error
		details, err = collect(c, func(r scanner) (string, error) {
			var id, parent, notused int64
			var detail string
			return detail, r.Scan(&id, &parent, &notused, &detail)
		}, "EXPLAIN QUERY PLAN "+query, args...)
		return err
	}))
	return strings.Join(details, " | ")
}

// A resource query reads the (app, bucket...) index of each table in each
// tier, never a full scan and never the primary key's bucket range. Runs on
// the driver's SQLite, so a planner change in an upgrade shows up here.
func TestResourceQueriesUseTheAppIndex(t *testing.T) {
	s := analyticsStore(t)
	for _, tier := range tiers {
		sfx := tier.suffix()
		f := ResourceApp("u")
		for _, q := range []struct {
			sql, index string
			n          int
		}{
			{statsForSQL(tier, f), "idx_ts_" + sfx + "_app_bucket", 5},
			{pathsForSQL(tier, f), "idx_tp_" + sfx + "_app_bucket", 6},
			{breakdownForSQL(tier, f), "idx_tb_" + sfx + "_app_dim_bucket", 7},
		} {
			plan := queryPlan(t, s, q.sql, q.n)
			if !strings.Contains(plan, "MULTI-INDEX OR") || !strings.Contains(plan, "USING INDEX "+q.index+" (app=?") ||
				!strings.Contains(plan, "USING INDEX "+q.index+" (app>? AND app<?)") {
				t.Fatalf("%v %s: %s", tier, q.index, plan)
			}
			if strings.Contains(plan, "SCAN traffic_") || strings.Contains(plan, "sqlite_autoindex") {
				t.Fatalf("%s", plan)
			}
		}
		plan := queryPlan(t, s, statsForSQL(tier, ExactApp("u")), 5)
		if !strings.Contains(plan, "USING INDEX idx_ts_"+sfx+"_app_bucket (app=? AND bucket>? AND bucket<?)") {
			t.Fatalf("%s", plan)
		}
	}
}

// The seek of a one-dimension, one-app read includes the dimension.
func TestExactBreakdownQuerySeeksAppDimensionAndBucket(t *testing.T) {
	s := analyticsStore(t)
	for _, tier := range tiers {
		sfx := tier.suffix()
		plan := queryPlan(t, s, breakdownForSQL(tier, ExactApp("u")), 7)
		if !strings.Contains(plan, "USING INDEX idx_tb_"+sfx+"_app_dim_bucket (app=? AND dimension=? AND bucket>? AND bucket<?)") {
			t.Fatalf("%v: %s", tier, plan)
		}
	}
}

type valueSum struct {
	value              string
	requests, bytesOut int64
}

func sortSums(out []valueSum) []valueSum {
	sort.Slice(out, func(i, j int) bool { return out[i].value < out[j].value })
	return out
}

func totalsOf(totals map[string][]BreakdownTotal, dim string) []valueSum {
	out := []valueSum{}
	for _, t := range totals[dim] {
		out = append(out, valueSum{t.Value, t.Requests, t.BytesOut})
	}
	return sortSums(out)
}

func summed(rows []BreakdownRow) []valueSum {
	byValue := map[string]*valueSum{}
	for _, r := range rows {
		v := byValue[r.Value]
		if v == nil {
			v = &valueSum{value: r.Value}
			byValue[r.Value] = v
		}
		v.requests += r.Requests
		v.bytesOut += r.BytesOut
	}
	out := []valueSum{}
	for _, v := range byValue {
		out = append(out, *v)
	}
	return sortSums(out)
}

// One BreakdownTotals read gives the same sums as one per-dimension read of
// each dimension, for the server, one exact key and one resource.
func TestBreakdownTotalsMatchThePerDimensionReads(t *testing.T) {
	s := analyticsStore(t)
	keys := []string{"u", "u-web", "ux", "u_-web", "v"}
	exact, resource := ExactApp("u"), ResourceApp("u")
	for _, tier := range tiers {
		var rows []BreakdownRow
		for k, key := range keys {
			k := int64(k)
			for _, bucket := range []int64{0, 60_000, 120_000, 180_000} {
				rows = append(rows,
					breakdownRow(bucket, key, "country", "US", 1+k),
					breakdownRow(bucket, key, "country", "DE", 2+bucket/60_000),
					breakdownRow(bucket, key, "ip", fmt.Sprintf("10.0.0.%d", k), 3),
					breakdownRow(bucket, key, "ip", "__other__", 5),
					breakdownRow(bucket, key, "method", "GET", 7))
			}
		}
		ok(t, s.WriteRows(tier, nil, nil, rows))

		for _, f := range []*AppFilter{nil, &exact, &resource} {
			got := must(s.BreakdownTotals(tier, f, []string{"country", "ip", "city"}, 60_000, 180_000, 100))
			for _, dim := range []string{"country", "ip", "city"} {
				var per []BreakdownRow
				if f == nil {
					per = must(s.BreakdownDimRowsBetween(tier, dim, 60_000, 180_000, 100))
				} else {
					per = must(s.BreakdownFor(tier, *f, dim, 60_000, 180_000, 100))
				}
				if g, w := totalsOf(got, dim), summed(per); !reflect.DeepEqual(g, w) {
					t.Fatalf("%v %v %s: %v, want %v", tier, f, dim, g, w)
				}
			}
			if _, ok := got["method"]; ok {
				t.Fatalf("%v %v: method was not requested", tier, f)
			}
		}
		got := must(s.BreakdownTotals(tier, &resource, []string{"country"}, 60_000, 180_000, 100))
		if g := totalsOf(got, "country"); !reflect.DeepEqual(g, []valueSum{{"DE", 14, 80}, {"US", 6, 80}}) {
			t.Fatalf("u (1+1) + u-web (2+2): %v", g)
		}
	}
}

// The limit caps the distinct values of each dimension separately, and a kept
// value is summed over all its rows.
func TestBreakdownTotalsCapEachDimensionSeparately(t *testing.T) {
	s := analyticsStore(t)
	var rows []BreakdownRow
	for _, ip := range []string{"a", "b", "c"} {
		rows = append(rows, breakdownRow(0, "u", "ip", ip, 1))
	}
	for _, ip := range []string{"a", "d", "e"} {
		rows = append(rows, breakdownRow(60_000, "u", "ip", ip, 10))
	}
	rows = append(rows, breakdownRow(0, "u", "country", "US", 1), breakdownRow(60_000, "u", "country", "DE", 1))
	ok(t, s.WriteRows(TierM1, nil, nil, rows))

	exact, resource := ExactApp("u"), ResourceApp("u")
	for _, f := range []*AppFilter{nil, &exact, &resource} {
		got := must(s.BreakdownTotals(TierM1, f, []string{"ip", "country"}, 0, maxI64, 3))
		if g := totalsOf(got, "ip"); !reflect.DeepEqual(g, []valueSum{{"a", 11, 40}, {"b", 1, 20}, {"c", 1, 20}}) {
			t.Fatalf("%v: %v", f, g)
		}
		if n := len(totalsOf(got, "country")); n != 2 {
			t.Fatalf("%v: country %d", f, n)
		}
	}
}

// The one-pass read keeps the per-dimension plans, and no plan sorts.
func TestBreakdownTotalsQueriesUseTheExpectedIndexes(t *testing.T) {
	s := analyticsStore(t)
	exact, resource := ExactApp("u"), ResourceApp("u")
	for _, tier := range tiers {
		sfx := tier.suffix()
		index := "idx_tb_" + sfx + "_app_dim_bucket"
		n := 5 + 12

		plan := queryPlan(t, s, breakdownTotalsSQL(tier, &exact, 12), n)
		if !strings.Contains(plan, "USING INDEX "+index+" (app=? AND dimension=? AND bucket>? AND bucket<?)") {
			t.Fatalf("%v: %s", tier, plan)
		}
		plan = queryPlan(t, s, breakdownTotalsSQL(tier, &resource, 12), n)
		if !strings.Contains(plan, "MULTI-INDEX OR") || !strings.Contains(plan, "USING INDEX "+index+" (app=?") ||
			!strings.Contains(plan, "USING INDEX "+index+" (app>? AND app<?)") || strings.Contains(plan, "SCAN traffic_") {
			t.Fatalf("%v: %s", tier, plan)
		}
		plan = queryPlan(t, s, breakdownTotalsSQL(tier, nil, 12), n)
		if !strings.Contains(plan, "USING INDEX sqlite_autoindex_traffic_breakdown_"+sfx+"_1 (bucket>? AND bucket<?)") {
			t.Fatalf("%v: %s", tier, plan)
		}
		for _, f := range []*AppFilter{nil, &exact, &resource} {
			if plan := queryPlan(t, s, breakdownTotalsSQL(tier, f, 12), n); strings.Contains(plan, "TEMP B-TREE") {
				t.Fatalf("%s", plan)
			}
		}
	}
}

// Compaction and retention read and delete whole bucket windows through the
// primary key (bucket, ...).
func TestBucketWindowQueriesUseThePrimaryKey(t *testing.T) {
	s := analyticsStore(t)
	for _, tier := range tiers {
		sfx := tier.suffix()
		pk := "sqlite_autoindex_traffic_breakdown_" + sfx + "_1"
		for _, q := range []struct {
			sql string
			n   int
		}{
			{fmt.Sprintf("SELECT %s FROM traffic_breakdown_%s WHERE bucket >= ?1 AND bucket < ?2 ORDER BY bucket", breakdownCols, sfx), 2},
			{fmt.Sprintf("DELETE FROM traffic_breakdown_%s WHERE bucket >= ?1 AND bucket < ?2", sfx), 2},
			{fmt.Sprintf("DELETE FROM traffic_breakdown_%s WHERE bucket < ?1", sfx), 1},
			{fmt.Sprintf("SELECT %s FROM traffic_breakdown_%s WHERE bucket >= ?1 AND bucket < ?2 AND dimension = ?3 ORDER BY requests DESC LIMIT ?4", breakdownCols, sfx), 4},
		} {
			if plan := queryPlan(t, s, q.sql, q.n); !strings.Contains(plan, "USING INDEX "+pk+" (bucket") {
				t.Fatalf("%s", plan)
			}
		}
	}
}

// breakdownIndexes lists (index name, its columns) of every breakdown-table
// index, the primary key's automatic index included.
func breakdownIndexes(t *testing.T, db *sql.DB) [][2]string {
	t.Helper()
	rows := must(db.Query(`SELECT m.name, group_concat(i.name, ',') FROM sqlite_master m,
         pragma_index_info(m.name) i
         WHERE m.type = 'index' AND m.tbl_name LIKE 'traffic_breakdown_%'
         GROUP BY m.name ORDER BY m.name`))
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var v [2]string
		ok(t, rows.Scan(&v[0], &v[1]))
		out = append(out, v)
	}
	ok(t, rows.Err())
	return out
}

// A database from before the (app, dimension, bucket) index gets it, loses
// the old index, keeps its rows, and ends with the indexes of a new database.
func TestApplyReplacesTheOldBreakdownIndex(t *testing.T) {
	db := rawDB(t, ":memory:")
	for _, sfx := range []string{"1m", "1h", "1d"} {
		_, err := db.Exec(fmt.Sprintf(`CREATE TABLE traffic_breakdown_%[1]s (
                bucket    INTEGER NOT NULL,
                app       TEXT    NOT NULL,
                dimension TEXT    NOT NULL,
                value     TEXT    NOT NULL,
                requests  INTEGER NOT NULL,
                bytes_out INTEGER NOT NULL,
                PRIMARY KEY (bucket, app, dimension, value)
            ) STRICT;
            CREATE INDEX idx_tb_%[1]s_app_bucket
                ON traffic_breakdown_%[1]s (app, bucket, dimension);
            INSERT INTO traffic_breakdown_%[1]s VALUES (60000, 'a', 'country', 'DE', 3, 30);`, sfx))
		ok(t, err)
	}
	ok(t, applyTrafficSchema(db))
	ok(t, applyTrafficSchema(db))

	fresh := rawDB(t, ":memory:")
	ok(t, applyTrafficSchema(fresh))
	migrated := breakdownIndexes(t, db)
	if want := breakdownIndexes(t, fresh); !reflect.DeepEqual(migrated, want) {
		t.Fatalf("%v != %v", migrated, want)
	}
	for _, sfx := range []string{"1m", "1h", "1d"} {
		if !slices.Contains(migrated, [2]string{"idx_tb_" + sfx + "_app_dim_bucket", "app,dimension,bucket"}) {
			t.Fatalf("%v", migrated)
		}
		for _, ix := range migrated {
			if ix[0] == "idx_tb_"+sfx+"_app_bucket" {
				t.Fatalf("%v", migrated)
			}
		}
		var n int64
		ok(t, db.QueryRow("SELECT COUNT(*) FROM traffic_breakdown_"+sfx).Scan(&n))
		if n != 1 {
			t.Fatalf("migration keeps the rows: %d", n)
		}
	}
}

func TestDeleteBreakdownValuesRemovesRejectedValuesInEveryTier(t *testing.T) {
	s := analyticsStore(t)
	for _, tier := range tiers {
		ok(t, s.WriteRows(tier, nil, nil, []BreakdownRow{
			breakdownRow(60_000, "a", "ip", "203.0.113.7", 2),
			breakdownRow(60_000, "a", "ip", "203.0.113.0/24", 3),
			breakdownRow(60_000, "a", "country", "203.0.113.7", 1),
		}))
	}
	deleted := must(s.DeleteBreakdownValues("ip", func(v string) bool { return strings.HasSuffix(v, "/24") }))
	if deleted != 3 {
		t.Fatalf("one rejected ip row per tier: %d", deleted)
	}
	for _, tier := range tiers {
		ips := must(s.BreakdownRange(tier, "a", "ip", 0, 120_000, 10))
		if len(ips) != 1 || ips[0].Value != "203.0.113.0/24" {
			t.Fatalf("%+v", ips)
		}
		if n := len(must(s.BreakdownRange(tier, "a", "country", 0, 120_000, 10))); n != 1 {
			t.Fatalf("other dimensions stay: %d", n)
		}
	}
}

func coord(value string, lat, lon float64) CityCoordRow {
	return CityCoordRow{Value: value, Lat: lat, Lon: lon}
}

// A refreshed GeoIP database can move a city; the latest coordinates win.
func TestCityCoordsTakeTheLatestCoordinatesOfAValue(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.RecordCityCoords([]CityCoordRow{coord("DE|BE|Berlin", 52.52, 13.405)}))
	ok(t, s.RecordCityCoords([]CityCoordRow{coord("DE|BE|Berlin", 1, 2)}))
	got := must(s.CityCoords([]string{"DE|BE|Berlin"}))
	if got["DE|BE|Berlin"] != (LatLon{1, 2}) {
		t.Fatalf("%v", got)
	}
}

// Retention drops the coordinates that no city row in any tier uses.
func TestRetentionPrunesCoordinatesOfCitiesWithoutRows(t *testing.T) {
	s := analyticsStore(t)
	now := 1_000 * dayMs2
	ok(t, s.WriteRows(TierM1, nil, nil, []BreakdownRow{
		breakdownRow(now-49*hourMs, "a", "city", "XX||Gone", 1),
		breakdownRow(now-hourMs, "a", "city", "DE|BE|Berlin", 1),
	}))
	ok(t, s.WriteRows(TierH1, nil, nil, []BreakdownRow{breakdownRow(now-dayMs2, "a", "city", "FR|IDF|Paris", 1)}))
	ok(t, s.WriteRows(TierD1, nil, nil, []BreakdownRow{
		breakdownRow(now-dayMs2, "a", "city", "IT|RM|Rome", 1),
		// Same value in another dimension does not keep the coordinates.
		breakdownRow(now-dayMs2, "a", "country", "YY||Other", 1),
	}))
	ok(t, s.RecordCityCoords([]CityCoordRow{
		coord("XX||Gone", 1, 1), coord("DE|BE|Berlin", 52.52, 13.405), coord("FR|IDF|Paris", 48.85, 2.35),
		coord("IT|RM|Rome", 41.9, 12.5), coord("YY||Other", 3, 3), coord("ZZ||Never", 4, 4),
	}))

	if n := must(s.Retention(now, 48, 30, 395)); n != 1+3 {
		t.Fatalf("1 expired breakdown row + 3 orphaned coordinates: %d", n)
	}
	all := []string{"XX||Gone", "DE|BE|Berlin", "FR|IDF|Paris", "IT|RM|Rome", "YY||Other", "ZZ||Never"}
	var kept []string
	for k := range must(s.CityCoords(all)) {
		kept = append(kept, k)
	}
	sort.Strings(kept)
	if !reflect.DeepEqual(kept, []string{"DE|BE|Berlin", "FR|IDF|Paris", "IT|RM|Rome"}) {
		t.Fatalf("%v", kept)
	}
}

// More values than one query chunk still resolve, and __other__ is skipped.
func TestCityCoordsResolvesMoreValuesThanOneChunk(t *testing.T) {
	s := analyticsStore(t)
	n := cityCoordsChunk*2 + 7
	var rows []CityCoordRow
	var values []string
	for i := 0; i < n; i++ {
		rows = append(rows, coord(fmt.Sprintf("C%d", i), float64(i), -float64(i)))
		values = append(values, fmt.Sprintf("C%d", i))
	}
	ok(t, s.RecordCityCoords(rows))
	values = append(values, "__other__", "unknown")

	got := must(s.CityCoords(values))
	if len(got) != n || got["C0"] != (LatLon{0, 0}) || got[fmt.Sprintf("C%d", n-1)] != (LatLon{float64(n - 1), -float64(n - 1)}) {
		t.Fatalf("%d entries", len(got))
	}
	if _, ok := got["__other__"]; ok {
		t.Fatal("__other__ has no coordinates")
	}
}

func TestCityCoordsReturnsOnlyTheRequestedKnownValues(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.RecordCityCoords([]CityCoordRow{coord("DE|BE|Berlin", 52.52, 13.405), coord("FR|IDF|Paris", 48.85, 2.35)}))
	got := must(s.CityCoords([]string{"FR|IDF|Paris", "DE||"}))
	if len(got) != 1 || got["FR|IDF|Paris"] != (LatLon{48.85, 2.35}) {
		t.Fatalf("%v", got)
	}
}

// A database file from before the coordinates table gets it on the next open.
func TestApplyAddsTheCityCoordsTableToAnExistingDatabase(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.execForTest("DROP TABLE traffic_city_coords"))
	ok(t, s.withConn(func(c *sql.Conn) error { return applyTrafficSchema(c) }))
	ok(t, s.RecordCityCoords([]CityCoordRow{coord("DE|BE|Berlin", 52.52, 13.405)}))
	if n := len(must(s.CityCoords([]string{"DE|BE|Berlin"}))); n != 1 {
		t.Fatalf("%d", n)
	}
}

// A panic in the merge callback rolls the transaction back; the store keeps
// working afterwards.
func TestCompactWindowPanicLeavesTheStoreUsable(t *testing.T) {
	s := analyticsStore(t)
	ok(t, s.FlushWindow([]StatsRow{statsRow(hourMs, "a", "h", 5, nil, nil)}, nil, nil))
	func() {
		defer func() { recover() }()
		s.CompactWindow(TierM1, TierH1, hourMs, 2*hourMs, func(_, _ TierRows) TierRows { panic("merge") })
	}()
	n := must(s.CompactWindow(TierM1, TierH1, hourMs, 2*hourMs, func(src, _ TierRows) TierRows { return src }))
	if n != 1 || len(must(s.StatsRowsBetween(TierM1, minI64, maxI64))) != 0 {
		t.Fatalf("written %d", n)
	}
}
