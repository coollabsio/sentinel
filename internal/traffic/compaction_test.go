package traffic

import (
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic/sketches"
)

const (
	minMS = 60_000
	hr    = hourMS
	day   = dayMS
)

func digestBytes(values ...float64) []byte {
	var d sketches.LatencyDigest
	d.Add(values...)
	return d.ToBytes()
}

func uniquesBytes(ips ...string) []byte {
	u := sketches.NewUniques()
	for _, s := range ips {
		u.AddIP(ip(s))
	}
	return u.ToBytes()
}

func statsRow(bucket int64, app, host string, requests int64, latency ...float64) store.StatsRow {
	return store.StatsRow{
		Bucket: bucket, App: app, Host: host, Requests: requests,
		BytesIn: 10, BytesOut: 20, S2xx: requests,
		LatencyTDigest: digestBytes(latency...), UniquesHLL: uniquesBytes(),
	}
}

func breakdownRow(bucket int64, value string, requests int64) store.BreakdownRow {
	return store.BreakdownRow{Bucket: bucket, App: "a", Dimension: "country", Value: value, Requests: requests, BytesOut: requests * 10}
}

func pathRow(bucket int64, path string, requests, bytesOut int64, latency ...float64) store.PathRow {
	return store.PathRow{Bucket: bucket, App: "a", Path: path, Requests: requests, BytesOut: bytesOut, LatencyTDigest: digestBytes(latency...)}
}

func openStore(t *testing.T) *store.AnalyticsStore {
	t.Helper()
	s, err := store.OpenAnalyticsInMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func statsH1(t *testing.T, s *store.AnalyticsStore, tier store.Tier) []store.StatsRow {
	return must(s.StatsRowsBetween(tier, math.MinInt64, math.MaxInt64))
}

func pathsOf(t *testing.T, s *store.AnalyticsStore, tier store.Tier) []store.PathRow {
	return must(s.PathsRowsBetween(tier, math.MinInt64, math.MaxInt64))
}

func breakdownOf(t *testing.T, s *store.AnalyticsStore, tier store.Tier) []store.BreakdownRow {
	return must(s.BreakdownRowsBetween(tier, math.MinInt64, math.MaxInt64))
}

func quantileOf(t *testing.T, blob []byte, q float64) float64 {
	t.Helper()
	return must(sketches.DecodeLatency(blob)).Quantile(q)
}

func countOf(t *testing.T, blob []byte) uint64 {
	t.Helper()
	return must(sketches.DecodeUniques(blob)).Count()
}

func eqInt[T comparable](t *testing.T, got, want T, msg ...any) {
	t.Helper()
	if got != want {
		t.Fatalf("got %v, want %v %v", got, want, msg)
	}
}

func TestCompactsTwoMinutesIntoOneHourRow(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	a := statsRow(hour, "a", "h", 3, 1, 2, 3)
	a.UniquesHLL = uniquesBytes("1.1.1.1", "1.1.1.2")
	b := statsRow(hour+minMS, "a", "h", 3, 8, 9, 10)
	b.UniquesHLL = uniquesBytes("1.1.1.2", "1.1.1.3")
	ok(t, s.FlushWindow([]store.StatsRow{a, b}, nil, nil))

	eqInt(t, must(Compact1mTo1h(s, hour+hr, 50)), 1, "one merged 1h stats row written")
	rows := statsH1(t, s, store.TierH1)
	eqInt(t, len(rows), 1)
	r := rows[0]
	if r.Bucket != hour || r.Requests != 6 || r.BytesIn != 20 || r.BytesOut != 40 || r.S2xx != 6 {
		t.Fatalf("row = %+v", r)
	}
	if p50 := quantileOf(t, r.LatencyTDigest, 0.5); !(p50 > 3 && p50 < 8) {
		t.Fatalf("merged p50 %v must span both source buckets", p50)
	}
	eqInt(t, countOf(t, r.UniquesHLL), 3, "HLL union of {.1,.2} and {.2,.3}")
	eqInt(t, len(statsH1(t, s, store.TierM1)), 0, "consumed 1m rows are deleted")
}

func TestGroupsStatsByAppAndHost(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow([]store.StatsRow{
		statsRow(hour, "a", "h1", 1, 1),
		statsRow(hour+minMS, "a", "h2", 2, 1),
		statsRow(hour+minMS, "b", "h1", 4, 1),
	}, nil, nil))
	eqInt(t, must(Compact1mTo1h(s, hour+hr, 50)), 3)
	rows := statsH1(t, s, store.TierH1)
	eqInt(t, len(rows), 3)
	for _, r := range rows {
		eqInt(t, r.Bucket, hour)
	}
}

func TestCompactsPathsWithMergedDigest(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow(nil, []store.PathRow{
		pathRow(hour, "/x", 2, 100, 1, 2, 3),
		pathRow(hour+minMS, "/x", 3, 200, 8, 9, 10),
		pathRow(hour+minMS, "/y", 1, 5, 4),
	}, nil))
	eqInt(t, must(Compact1mTo1h(s, hour+hr, 50)), 2)
	x := findPath(t, pathsOf(t, s, store.TierH1), "/x")
	if x.Requests != 5 || x.BytesOut != 300 {
		t.Fatalf("x = %+v", x)
	}
	if p50 := quantileOf(t, x.LatencyTDigest, 0.5); !(p50 > 3 && p50 < 8) {
		t.Fatalf("merged per-path p50 %v", p50)
	}
	eqInt(t, len(pathsOf(t, s, store.TierM1)), 0)
}

func TestOtherRowsSumIntoASingleOtherRow(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow(nil, nil, []store.BreakdownRow{
		breakdownRow(hour, "US", 5), breakdownRow(hour, "__other__", 2), breakdownRow(hour+minMS, "__other__", 3),
	}))
	must(Compact1mTo1h(s, hour+hr, 50))
	rows := breakdownOf(t, s, store.TierH1)
	eqInt(t, len(rows), 2, "one US row + exactly one __other__ row")
	o := findRow(t, rows, "__other__")
	if o.Requests != 5 || o.BytesOut != 50 || findRow(t, rows, "US").Requests != 5 {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestOtherNeverCompetesForATopnSlot(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow(nil, nil, []store.BreakdownRow{
		breakdownRow(hour, "A", 10), breakdownRow(hour, "B", 8), breakdownRow(hour, "__other__", 9),
	}))
	eqInt(t, must(compactTier(s, store.TierM1, store.TierH1, hr, hour+hr, 2, 0)), 3)
	rows := breakdownOf(t, s, store.TierH1)
	eqInt(t, len(rows), 3, "A + B kept, one __other__ row")
	eqInt(t, findRow(t, rows, "A").Requests, 10)
	eqInt(t, findRow(t, rows, "B").Requests, 8, "__other__ must not evict a real value")
	eqInt(t, findRow(t, rows, "__other__").Requests, 9, "carried through untouched")
}

func TestCappedValuesFoldIntoTheExistingOtherBucket(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow(nil, nil, []store.BreakdownRow{
		breakdownRow(hour, "A", 10), breakdownRow(hour, "B", 4), breakdownRow(hour, "C", 3), breakdownRow(hour, "__other__", 2),
	}))
	must(compactTier(s, store.TierM1, store.TierH1, hr, hour+hr, 1, 0))
	rows := breakdownOf(t, s, store.TierH1)
	eqInt(t, len(rows), 2)
	eqInt(t, findRow(t, rows, "A").Requests, 10)
	eqInt(t, findRow(t, rows, "__other__").Requests, 9, "B(4) + C(3) evicted, plus the incoming __other__(2)")
}

func TestCompactsHoursIntoDays(t *testing.T) {
	s := openStore(t)
	d := int64(100 * day)
	ok(t, s.WriteRows(store.TierH1, []store.StatsRow{statsRow(d+hr, "a", "h", 2, 1), statsRow(d+5*hr, "a", "h", 3, 2)}, nil, nil))
	eqInt(t, must(Compact1hTo1d(s, d+2*day, 50)), 1)
	rows := statsH1(t, s, store.TierD1)
	if len(rows) != 1 || rows[0].Bucket != d || rows[0].Requests != 5 {
		t.Fatalf("rows = %+v", rows)
	}
	eqInt(t, len(statsH1(t, s, store.TierH1)), 0)
}

func TestKeepsRecentHoursForTheRolling24hWindow(t *testing.T) {
	s := openStore(t)
	d := int64(100 * day)
	ok(t, s.WriteRows(store.TierH1, []store.StatsRow{statsRow(d-hr, "a", "h", 5, 1)}, nil, nil))
	eqInt(t, must(Compact1hTo1d(s, d+hr/2, 50)), 0)
	eqInt(t, len(statsH1(t, s, store.TierH1)), 1, "an hour younger than 24h must not be compacted")
	eqInt(t, len(statsH1(t, s, store.TierD1)), 0)
}

func TestLeavesRowsAtOrAfterNowUntouched(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	now := hour + hr
	ok(t, s.FlushWindow([]store.StatsRow{statsRow(hour, "a", "h", 1, 1), statsRow(now, "a", "h", 7, 1)}, nil, nil))
	eqInt(t, must(Compact1mTo1h(s, now, 50)), 1)
	left := statsH1(t, s, store.TierM1)
	if len(left) != 1 || left[0].Bucket != now || left[0].Requests != 7 {
		t.Fatalf("leftover = %+v", left)
	}
	coarse := statsH1(t, s, store.TierH1)
	if len(coarse) != 1 || coarse[0].Requests != 1 {
		t.Fatalf("coarse = %+v", coarse)
	}
}

func TestEmptyFinerTierIsANoop(t *testing.T) {
	s := openStore(t)
	eqInt(t, must(Compact1mTo1h(s, 100*hr, 50)), 0)
	eqInt(t, must(Compact1hTo1d(s, 100*day, 50)), 0)
	eqInt(t, len(statsH1(t, s, store.TierH1)), 0)
}

func TestCorruptSketchBlobDegradesInsteadOfFailing(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	bad := statsRow(hour, "a", "h", 4, 1)
	bad.LatencyTDigest = []byte{0xff, 0xff, 0xff}
	bad.UniquesHLL = []byte{0xff, 0xff, 0xff}
	ok(t, s.FlushWindow([]store.StatsRow{bad, statsRow(hour+minMS, "a", "h", 1, 5)}, nil, nil))
	eqInt(t, must(Compact1mTo1h(s, hour+hr, 50)), 1)
	rows := statsH1(t, s, store.TierH1)
	eqInt(t, rows[0].Requests, 5, "counters still roll up")
	if p50 := quantileOf(t, rows[0].LatencyTDigest, 0.5); math.Abs(p50-5) >= 1e-9 {
		t.Fatalf("only the readable digest survives, p50 = %v", p50)
	}
	if _, err := sketches.DecodeUniques(rows[0].UniquesHLL); err != nil {
		t.Fatal(err)
	}
}

func TestNonAlignedCadenceNeverCompactsAHalfOpenHour(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow([]store.StatsRow{
		statsRow(hour, "a", "h", 1, 1), statsRow(hour+minMS, "a", "h", 1, 1), statsRow(hour+2*minMS, "a", "h", 1, 1),
	}, nil, nil))
	eqInt(t, must(Compact1mTo1h(s, hour+3*minMS, 50)), 0, "the hour `now` falls inside must not be compacted")
	eqInt(t, len(statsH1(t, s, store.TierM1)), 3)
	eqInt(t, len(statsH1(t, s, store.TierH1)), 0)

	ok(t, s.FlushWindow([]store.StatsRow{
		statsRow(hour+4*minMS, "a", "h", 1, 100), statsRow(hour+30*minMS, "a", "h", 1, 100), statsRow(hour+58*minMS, "a", "h", 1, 100),
	}, nil, nil))
	eqInt(t, must(Compact1mTo1h(s, hour+hr+minMS, 50)), 1)
	rows := statsH1(t, s, store.TierH1)
	if len(rows) != 1 || rows[0].Bucket != hour || rows[0].Requests != 6 {
		t.Fatalf("rows = %+v", rows)
	}
	if q := quantileOf(t, rows[0].LatencyTDigest, 0); math.Abs(q-1) >= 1e-6 {
		t.Fatalf("q0 = %v", q)
	}
	if q := quantileOf(t, rows[0].LatencyTDigest, 1); math.Abs(q-100) >= 1e-6 {
		t.Fatalf("q1 = %v", q)
	}
	eqInt(t, len(statsH1(t, s, store.TierM1)), 0)
}

func TestAMultiHourBacklogCompactsOneHourAtATime(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow([]store.StatsRow{
		statsRow(hour+minMS, "a", "h", 1, 1), statsRow(hour+hr+minMS, "a", "h", 2, 1), statsRow(hour+3*hr+minMS, "a", "h", 4, 1),
	}, nil, nil))
	eqInt(t, must(Compact1mTo1h(s, hour+4*hr, 50)), 3)
	var got [][2]int64
	for _, r := range statsH1(t, s, store.TierH1) {
		got = append(got, [2]int64{r.Bucket, r.Requests})
	}
	if want := [][2]int64{{hour, 1}, {hour + hr, 2}, {hour + 3*hr, 4}}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestASecondSweepOverCompactedDataIsANoop(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow([]store.StatsRow{statsRow(hour, "a", "h", 3, 1)}, []store.PathRow{pathRow(hour, "/x", 3, 30, 1)}, []store.BreakdownRow{breakdownRow(hour, "US", 3)}))
	eqInt(t, must(Compact1mTo1h(s, hour+hr, 50)), 3)
	eqInt(t, must(Compact1mTo1h(s, hour+hr, 50)), 0, "nothing left to re-compact")
	st := statsH1(t, s, store.TierH1)
	if len(st) != 1 || st[0].Requests != 3 || pathsOf(t, s, store.TierH1)[0].Requests != 3 || breakdownOf(t, s, store.TierH1)[0].Requests != 3 {
		t.Fatal("rows doubled by the second sweep")
	}
}

func TestPathsAreRecappedWithAnOtherRow(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	var rows []store.PathRow
	for i := range int64(5) {
		r := pathRow(hour+i*minMS, fmt.Sprintf("/p%d", i), 100-i, 10, 1)
		r.S4xx, r.S5xx = i, i*2
		rows = append(rows, r)
	}
	ok(t, s.FlushWindow(nil, rows, nil))
	must(compactTier(s, store.TierM1, store.TierH1, hr, hour+hr, 2, 0))

	got := pathsOf(t, s, store.TierH1)
	eqInt(t, len(got), 3, "2 kept paths + 1 __other__ row")
	var kept []string
	for _, r := range got {
		if r.Path != "__other__" {
			kept = append(kept, r.Path)
		}
	}
	slices.Sort(kept)
	if !slices.Equal(kept, []string{"/p0", "/p1"}) {
		t.Fatalf("kept = %v", kept)
	}
	o := findPath(t, got, "__other__")
	if o.Requests != 98+97+96 || o.BytesOut != 30 || o.S4xx != 2+3+4 || o.S5xx != 4+6+8 {
		t.Fatalf("other = %+v", o)
	}
	if _, err := sketches.DecodeLatency(o.LatencyTDigest); err != nil {
		t.Fatal("the __other__ digest must be an empty-but-decodable sketch")
	}
}

func TestIncomingOtherPathRowsDoNotCompeteForASlot(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	mk := func(path string, n int64) store.PathRow { return pathRow(hour, path, n, n, 1) }
	ok(t, s.FlushWindow(nil, []store.PathRow{mk("/a", 10), mk("/b", 8), mk("__other__", 9)}, nil))
	must(compactTier(s, store.TierM1, store.TierH1, hr, hour+hr, 2, 0))
	got := pathsOf(t, s, store.TierH1)
	eqInt(t, len(got), 3, "/a + /b kept, exactly one __other__ row")
	eqInt(t, findPath(t, got, "/b").Requests, 8, "__other__(9) must not evict /b(8)")
	eqInt(t, findPath(t, got, "__other__").Requests, 9)
}

func manyValues(hour int64, n int) []store.BreakdownRow {
	out := make([]store.BreakdownRow, n)
	for i := range n {
		out[i] = breakdownRow(hour, fmt.Sprintf("v%04d", i), int64(n-i))
	}
	return out
}

func TestAConfiguredTopnAboveTheFloorIsRespected(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow(nil, nil, manyValues(hour, 250)))
	must(Compact1mTo1h(s, hour+hr, 300))
	rows := breakdownOf(t, s, store.TierH1)
	eqInt(t, len(rows), 250, "a cap of 300 keeps all 250 values")
	for _, r := range rows {
		if r.Value == "__other__" {
			t.Fatal("unexpected __other__ row")
		}
	}
}

func TestAConfiguredTopnBelowTheFloorIsWidenedToIt(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow(nil, nil, manyValues(hour, 250)))
	must(Compact1mTo1h(s, hour+hr, 50))
	rows := breakdownOf(t, s, store.TierH1)
	eqInt(t, len(rows), 201, "capped at the floor of 200, plus one __other__")
	n := 0
	for _, r := range rows {
		if r.Value == "__other__" {
			n++
		}
	}
	eqInt(t, n, 1)
}

func TestALateFinerRowMergesIntoTheExistingCoarseRow(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	var early []store.StatsRow
	for i := range int64(3) {
		r := statsRow(hour+i*minMS, "a", "h", 1, 1)
		r.UniquesHLL = uniquesBytes(fmt.Sprintf("1.1.1.%d", i+1))
		early = append(early, r)
	}
	ok(t, s.FlushWindow(early, []store.PathRow{pathRow(hour, "/x", 3, 30, 1, 1, 1)}, []store.BreakdownRow{breakdownRow(hour, "US", 3)}))
	eqInt(t, must(Compact1mTo1h(s, hour+hr, 50)), 3)

	late := statsRow(hour+59*minMS, "a", "h", 1, 100)
	late.UniquesHLL = uniquesBytes("1.1.1.4")
	ok(t, s.FlushWindow([]store.StatsRow{late}, []store.PathRow{pathRow(hour+59*minMS, "/x", 1, 10, 100)}, []store.BreakdownRow{breakdownRow(hour+59*minMS, "US", 1)}))
	eqInt(t, must(Compact1mTo1h(s, hour+hr+5*minMS, 50)), 3)

	rows := statsH1(t, s, store.TierH1)
	if len(rows) != 1 || rows[0].Bucket != hour || rows[0].Requests != 4 || rows[0].BytesIn != 40 {
		t.Fatalf("rows = %+v", rows)
	}
	if q := quantileOf(t, rows[0].LatencyTDigest, 0); math.Abs(q-1) >= 1e-6 {
		t.Fatalf("q0 = %v", q)
	}
	if q := quantileOf(t, rows[0].LatencyTDigest, 1); math.Abs(q-100) >= 1e-6 {
		t.Fatalf("q1 = %v", q)
	}
	eqInt(t, countOf(t, rows[0].UniquesHLL), 4, "union of three visitors and the late one")

	paths := pathsOf(t, s, store.TierH1)
	if len(paths) != 1 || paths[0].Requests != 4 || paths[0].BytesOut != 40 {
		t.Fatalf("paths = %+v", paths)
	}
	if q := quantileOf(t, paths[0].LatencyTDigest, 0); math.Abs(q-1) >= 1e-6 {
		t.Fatalf("path q0 = %v", q)
	}
	if q := quantileOf(t, paths[0].LatencyTDigest, 1); math.Abs(q-100) >= 1e-6 {
		t.Fatalf("path q1 = %v", q)
	}
	bd := breakdownOf(t, s, store.TierH1)
	if len(bd) != 1 || bd[0].Requests != 4 || bd[0].BytesOut != 40 {
		t.Fatalf("breakdown = %+v", bd)
	}
	eqInt(t, len(statsH1(t, s, store.TierM1)), 0)
}

func TestALateRowReCapsTheCoarseBucketInsteadOfWideningIt(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow(nil, nil, []store.BreakdownRow{breakdownRow(hour, "A", 10), breakdownRow(hour, "B", 8), breakdownRow(hour, "C", 3)}))
	must(compactTier(s, store.TierM1, store.TierH1, hr, hour+hr, 2, 0))
	ok(t, s.FlushWindow(nil, nil, []store.BreakdownRow{breakdownRow(hour+59*minMS, "D", 100)}))
	must(compactTier(s, store.TierM1, store.TierH1, hr, hour+hr+minMS, 2, 0))

	var got []valueCount
	for _, r := range breakdownOf(t, s, store.TierH1) {
		got = append(got, valueCount{r.Value, r.Requests})
	}
	slices.SortFunc(got, func(x, y valueCount) int { return strings.Compare(x.value, y.value) })
	if want := []valueCount{{"A", 10}, {"D", 100}, {"__other__", 11}}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestASweepWithNothingToAddLeavesTheCoarseRowByteIdentical(t *testing.T) {
	s := openStore(t)
	hour := int64(100 * hr)
	ok(t, s.FlushWindow([]store.StatsRow{statsRow(hour, "a", "h", 3, 1, 2, 3)}, nil, nil))
	must(Compact1mTo1h(s, hour+hr, 50))
	before := statsH1(t, s, store.TierH1)
	eqInt(t, must(Compact1mTo1h(s, hour+5*hr, 50)), 0)
	if after := statsH1(t, s, store.TierH1); !reflect.DeepEqual(after, before) {
		t.Fatalf("before %+v after %+v", before, after)
	}
}

func TestFloorsAreUtcAndHandlePreEpochTimestamps(t *testing.T) {
	eqInt(t, floorTo(100*hr+59*minMS, hr), 100*hr)
	eqInt(t, floorTo(100*day+23*hr, day), 100*day)
	eqInt(t, floorTo(-minMS, hr), -hr)
	eqInt(t, floorTo(-hr, day), -day)
}
