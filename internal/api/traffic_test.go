package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic"
	"github.com/coollabsio/sentinel/internal/traffic/sketches"
)

const (
	// 2023-11-14T22:13:20Z. Both seeded buckets sit inside trRange.
	trBucket     int64 = 1_700_000_000_000
	trNextBucket       = trBucket + 60_000
	trRange            = "from=2023-11-14T22:00:00Z&to=2023-11-14T23:00:00Z"
)

func trDigest(values ...float64) []byte {
	var d sketches.LatencyDigest
	d.Add(values...)
	return d.ToBytes()
}

func trUniques(lo, hi uint32) []byte {
	u := sketches.NewUniques()
	for i := lo; i < hi; i++ {
		u.AddIP(netip.AddrFrom4([4]byte{byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)}))
	}
	return u.ToBytes()
}

func trRamp(lo, hi int) []float64 {
	out := make([]float64, 0, hi-lo+1)
	for v := lo; v <= hi; v++ {
		out = append(out, float64(v))
	}
	return out
}

func trStats(bucket int64, app, host string, requests int64, latency, uniques []byte) store.StatsRow {
	return store.StatsRow{
		Bucket: bucket, App: app, Host: host, Requests: requests,
		BytesIn: requests * 10, BytesOut: requests * 100,
		S2xx: requests - 2, S3xx: 1, S4xx: 1, S5xx: 0,
		LatencyTDigest: latency, UniquesHLL: uniques,
	}
}

func trPath(bucket int64, app, path string, requests int64, latency []byte) store.PathRow {
	return store.PathRow{
		Bucket: bucket, App: app, Path: path, Requests: requests,
		BytesOut: requests * 100, S4xx: 2, S5xx: 1, LatencyTDigest: latency,
	}
}

func trBD(bucket int64, app, value string, requests int64) store.BreakdownRow {
	return store.BreakdownRow{
		Bucket: bucket, App: app, Dimension: "country", Value: value,
		Requests: requests, BytesOut: requests * 100,
	}
}

func trCityBD(bucket int64, app, value string, requests int64) store.BreakdownRow {
	r := trBD(bucket, app, value, requests)
	r.Dimension = "city"
	return r
}

func trMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// trSeeded: two hosts of app-a in one bucket plus a second bucket's paths
// and breakdown, so grouping across buckets is exercised for real.
func trSeeded(t *testing.T) *store.AnalyticsStore {
	t.Helper()
	a := memoryAnalytics(t)
	trMust(t, a.FlushWindow(
		[]store.StatsRow{
			trStats(trBucket, "app-a", "h1", 10, trDigest(trRamp(1, 100)...), trUniques(0, 500)),
			trStats(trBucket, "app-a", "h2", 30, trDigest(trRamp(101, 200)...), trUniques(250, 750)),
			trStats(trBucket, "app-b", "h1", 7, trDigest(trRamp(1, 10)...), trUniques(0, 10)),
		},
		[]store.PathRow{
			trPath(trBucket, "app-a", "/a", 5, trDigest(trRamp(1, 10)...)),
			trPath(trBucket, "app-a", "/b", 2, trDigest(trRamp(1, 10)...)),
			trPath(trNextBucket, "app-a", "/a", 3, trDigest(trRamp(1, 10)...)),
			trPath(trNextBucket, "app-a", "/b", 20, trDigest(trRamp(1, 10)...)),
			trPath(trBucket, "app-b", "/a", 4, trDigest(trRamp(1, 10)...)),
		},
		[]store.BreakdownRow{
			trBD(trBucket, "app-a", "US", 5),
			trBD(trBucket, "app-a", "DE", 3),
			trBD(trNextBucket, "app-a", "US", 4),
			trBD(trNextBucket, "app-a", "FR", 10),
			trBD(trBucket, "app-b", "US", 6),
		},
	))
	return a
}

// trSeededCities: trSeeded plus city rows, Berlin with coordinates.
func trSeededCities(t *testing.T) *store.AnalyticsStore {
	t.Helper()
	a := trSeeded(t)
	trMust(t, a.FlushWindow(nil, nil, []store.BreakdownRow{
		trCityBD(trBucket, "app-a", "DE|BE|Berlin", 5),
		trCityBD(trNextBucket, "app-a", "DE|BE|Berlin", 4),
		trCityBD(trBucket, "app-a", "SG||Singapore", 2),
		trCityBD(trBucket, "app-a", "__other__", 1),
		trCityBD(trBucket, "app-b", "DE|BE|Berlin", 6),
	}))
	trMust(t, a.RecordCityCoords([]store.CityCoordRow{{Value: "DE|BE|Berlin", Lat: 52.52, Lon: 13.405}}))
	return a
}

// trSeededResource: resource `res` owns `res` and `res-web`, both saw one
// client IP. `resx` is a different resource.
func trSeededResource(t *testing.T) *store.AnalyticsStore {
	t.Helper()
	a := memoryAnalytics(t)
	trMust(t, a.FlushWindow(
		[]store.StatsRow{
			trStats(trBucket, "res", "h1", 10, trDigest(trRamp(1, 100)...), trUniques(5, 6)),
			trStats(trNextBucket, "res-web", "h1", 30, trDigest(trRamp(101, 200)...), trUniques(5, 6)),
			trStats(trBucket, "resx", "h1", 1_000, trDigest(trRamp(5_000, 6_000)...), trUniques(100, 200)),
		},
		[]store.PathRow{
			trPath(trBucket, "res", "/", 5, trDigest(trRamp(1, 10)...)),
			trPath(trNextBucket, "res", "/", 1, trDigest(trRamp(1, 10)...)),
			trPath(trBucket, "res-web", "/", 7, trDigest(trRamp(1, 10)...)),
			trPath(trBucket, "resx", "/", 900, trDigest(trRamp(1, 10)...)),
		},
		[]store.BreakdownRow{
			trBD(trBucket, "res", "US", 5),
			trBD(trNextBucket, "res-web", "US", 4),
			trBD(trBucket, "res-web", "DE", 3),
			trBD(trBucket, "resx", "US", 100),
		},
	))
	return a
}

func trGet(t *testing.T, uri string) (int, any) {
	t.Helper()
	return getJSON(t, testState(t, memoryStore(t), trSeeded(t)), uri)
}

func trGetRes(t *testing.T, uri string) (int, any) {
	t.Helper()
	return getJSON(t, testState(t, memoryStore(t), trSeededResource(t)), uri)
}

func trGetCities(t *testing.T, uri string) (int, any) {
	t.Helper()
	return getJSON(t, testState(t, memoryStore(t), trSeededCities(t)), uri)
}

func trWith(t *testing.T, a *store.AnalyticsStore, uri string) (int, any) {
	t.Helper()
	return getJSON(t, testState(t, memoryStore(t), a), uri)
}

// trAt walks decoded JSON by object keys (string) and array indexes (int).
func trAt(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			arr, _ := v.([]any)
			if k < 0 || k >= len(arr) {
				return nil
			}
			v = arr[k]
		}
	}
	return v
}

func trHas(v any, key string) bool {
	m, _ := v.(map[string]any)
	_, found := m[key]
	return found
}

func trArr(t *testing.T, v any) []any {
	t.Helper()
	arr, isArr := v.([]any)
	if !isArr {
		t.Fatalf("not an array: %v", v)
	}
	return arr
}

func trIsInt(v any) bool {
	n, isNum := v.(json.Number)
	if !isNum {
		return false
	}
	_, err := strconv.ParseInt(n.String(), 10, 64)
	return err == nil
}

// trInt asserts v is the JSON integer want, as serde's Value == i64 does.
func trInt(t *testing.T, v any, want int64, msg ...any) {
	t.Helper()
	n, isNum := v.(json.Number)
	if !isNum || n.String() != strconv.FormatInt(want, 10) {
		t.Errorf("got %v, want %d %s", v, want, fmt.Sprint(msg...))
	}
}

func trUint(t *testing.T, v any) uint64 {
	t.Helper()
	n, _ := v.(json.Number)
	u, err := strconv.ParseUint(n.String(), 10, 64)
	if err != nil {
		t.Fatalf("not a u64: %v", v)
	}
	return u
}

func trF64(t *testing.T, v any) float64 {
	t.Helper()
	n, isNum := v.(json.Number)
	if !isNum {
		t.Fatalf("not a number: %v", v)
	}
	f, err := n.Float64()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// trFloat asserts v is the JSON float want, as serde's Value == f64 does.
func trFloat(t *testing.T, v any, want float64, msg ...any) {
	t.Helper()
	n, isNum := v.(json.Number)
	f, err := n.Float64()
	if !isNum || err != nil || trIsInt(v) || f != want {
		t.Errorf("got %v, want float %v %s", v, want, fmt.Sprint(msg...))
	}
}

func trStr(t *testing.T, v any, want string, msg ...any) {
	t.Helper()
	if s, isStr := v.(string); !isStr || s != want {
		t.Errorf("got %v, want %q %s", v, want, fmt.Sprint(msg...))
	}
}

func trStatus(t *testing.T, got, want int, msg ...any) {
	t.Helper()
	if got != want {
		t.Errorf("status %d, want %d %s", got, want, fmt.Sprint(msg...))
	}
}

func trJSON(t *testing.T, got any, want string, msg ...any) {
	t.Helper()
	if w := decodeJSON([]byte(want)); !reflect.DeepEqual(got, w) {
		t.Errorf("got %#v, want %s %s", got, want, fmt.Sprint(msg...))
	}
}

func TestTopPathsReturnsErrorCounts(t *testing.T) {
	empty := (&sketches.LatencyDigest{}).ToBytes()
	paths := topPaths([]store.PathRow{
		trPath(0, "app", "/checkout", 4, empty),
		trPath(60_000, "app", "/checkout", 6, empty),
	}, 10)
	if len(paths) != 1 {
		t.Fatalf("len %d", len(paths))
	}
	if paths[0].Requests != 10 || paths[0].S4xx != 4 || paths[0].S5xx != 2 {
		t.Errorf("got %+v", paths[0])
	}
}

func TestTierReadsCoverEveryTierFlooredToItsBucket(t *testing.T) {
	from := trBucket
	to := trBucket + hourMs
	reads := tierReads(from, to)

	if reads[0].tier != store.TierM1 || reads[1].tier != store.TierH1 || reads[2].tier != store.TierD1 {
		t.Errorf("tiers %v", reads)
	}
	for _, r := range reads {
		if r.hi != to {
			t.Errorf("every tier read runs to the requested end: %v", r)
		}
	}
	if reads[0].lo != (from/minuteMs)*minuteMs || reads[1].lo != (from/hourMs)*hourMs || reads[2].lo != (from/dayMs)*dayMs {
		t.Errorf("lows %v", reads)
	}
	if !(reads[2].lo <= reads[1].lo && reads[1].lo <= reads[0].lo && reads[0].lo <= from) {
		t.Error("coarser tiers floor to an earlier-or-equal boundary")
	}
}

func TestARangeSplitAcrossTiersIsSummedNotDropped(t *testing.T) {
	a := memoryAnalytics(t)
	trMust(t, a.WriteRows(store.TierD1, []store.StatsRow{trStats(0, "app-a", "h", 100, trDigest(1.0), nil)}, nil, nil))
	trMust(t, a.WriteRows(store.TierH1, []store.StatsRow{trStats(dayMs, "app-a", "h", 20, trDigest(1.0), nil)}, nil, nil))
	trMust(t, a.FlushWindow([]store.StatsRow{trStats(dayMs+hourMs, "app-a", "h", 3, trDigest(1.0), nil)}, nil, nil))

	s, j := trWith(t, a, "/api/app/app-a/traffic/overview?to=2100-01-01T00:00:00Z")
	trStatus(t, s, http.StatusOK)
	trInt(t, trAt(j, "requests"), 123, "100 (1d) + 20 (1h) + 3 (1m) must all be summed across tiers")
}

func TestAppsListsRecordedApps(t *testing.T) {
	s, j := trGet(t, "/api/traffic/apps")
	trStatus(t, s, http.StatusOK)
	trJSON(t, j, `["app-a","app-b"]`)
}

func TestAttributionIsNullWhenGeoipHasNotResolvedYet(t *testing.T) {
	s, j := trGet(t, "/api/traffic/attribution")
	trStatus(t, s, http.StatusOK)
	if !trHas(j, "attribution") || trAt(j, "attribution") != nil {
		t.Errorf("got %v", j)
	}
}

func TestAttributionReportsTheResolvedString(t *testing.T) {
	st := testState(t, memoryStore(t), trSeeded(t))
	v := "IP Geolocation by DB-IP (https://db-ip.com)"
	st.GeoIPAttribution.Set(&v)
	s, j := getJSON(t, st, "/api/traffic/attribution")
	trStatus(t, s, http.StatusOK)
	trStr(t, trAt(j, "attribution"), v)
}

func TestAttributionReflectsALaterSourceSwapNotTheBootValue(t *testing.T) {
	st := testState(t, memoryStore(t), trSeeded(t))
	first := "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com"
	second := "IP Geolocation by DB-IP (https://db-ip.com)"
	st.GeoIPAttribution.Set(&first)
	st.GeoIPAttribution.Set(&second)
	s, j := getJSON(t, st, "/api/traffic/attribution")
	trStatus(t, s, http.StatusOK)
	trStr(t, trAt(j, "attribution"), second, "the endpoint must report the latest write, not the first")
}

func TestOverviewMergesEveryHostOfTheApp(t *testing.T) {
	s, j := trGet(t, "/api/app/app-a/traffic/overview?"+trRange)
	trStatus(t, s, http.StatusOK)

	trInt(t, trAt(j, "requests"), 40, "10 (h1) + 30 (h2)")
	trInt(t, trAt(j, "bytes_in"), 400)
	trInt(t, trAt(j, "bytes_out"), 4000)
	trInt(t, trAt(j, "status", "s2xx"), 36, "8 + 28")
	trInt(t, trAt(j, "status", "s3xx"), 2)
	trInt(t, trAt(j, "status", "s4xx"), 2)
	trInt(t, trAt(j, "status", "s5xx"), 0)

	p50 := trF64(t, trAt(j, "latency", "p50"))
	p95 := trF64(t, trAt(j, "latency", "p95"))
	p99 := trF64(t, trAt(j, "latency", "p99"))
	if p50 < 90 || p50 > 112 {
		t.Errorf("p50 was %v", p50)
	}
	if p95 < 180 || p95 > 200 {
		t.Errorf("p95 was %v", p95)
	}
	if p99 < p95 || p99 > 201 {
		t.Errorf("p99 was %v", p99)
	}

	if uniq := trUint(t, trAt(j, "unique_visitors")); uniq < 712 || uniq > 788 {
		t.Errorf("unique_visitors was %d", uniq)
	}
}

func TestOverviewOfAnAppWithoutDataIsZeroedNot404(t *testing.T) {
	s, j := trGet(t, "/api/app/nosuch/traffic/overview?"+trRange)
	trStatus(t, s, http.StatusOK, "no data in range is not 'not enabled'")
	trInt(t, trAt(j, "requests"), 0)
	trFloat(t, trAt(j, "latency", "p50"), 0.0)
	trInt(t, trAt(j, "unique_visitors"), 0)
}

func TestOverviewSkipsUndecodableSketchesWithoutFailing(t *testing.T) {
	a := memoryAnalytics(t)
	fifty := make([]float64, 20)
	for i := range fifty {
		fifty[i] = 50
	}
	trMust(t, a.FlushWindow([]store.StatsRow{
		trStats(trBucket, "app-a", "good", 4, trDigest(fifty...), trUniques(1, 2)),
		// Truncated postcard varints: neither blob can decode.
		trStats(trBucket, "app-a", "corrupt", 6, []byte{0xff, 0xff}, []byte{0xff, 0xff}),
	}, nil, nil))

	s, j := trWith(t, a, "/api/app/app-a/traffic/overview?"+trRange)
	trStatus(t, s, http.StatusOK, "one corrupt blob must not fail the query")
	trInt(t, trAt(j, "requests"), 10, "counters from both rows still count")
	if p50 := trF64(t, trAt(j, "latency", "p50")); p50 < 49 || p50 > 51 {
		t.Errorf("the decodable digest must still drive the quantiles, got %v", p50)
	}
	trInt(t, trAt(j, "unique_visitors"), 1)
}

func TestPathsSumAcrossBucketsAndSortByRequests(t *testing.T) {
	s, j := trGet(t, "/api/app/app-a/traffic/paths?"+trRange)
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	if len(rows) != 2 {
		t.Fatalf("len %d", len(rows))
	}
	trStr(t, trAt(rows[0], "path"), "/b", "22 requests must outrank /a's 8")
	trStr(t, trAt(rows[0], "app"), "app-a", "every row carries its owning app")
	trInt(t, trAt(rows[0], "requests"), 22)
	trInt(t, trAt(rows[0], "bytes_out"), 2200)
	trStr(t, trAt(rows[1], "path"), "/a")
	trStr(t, trAt(rows[1], "app"), "app-a")
	trInt(t, trAt(rows[1], "requests"), 8)
	if trF64(t, trAt(rows[0], "p50")) <= 0 || trF64(t, trAt(rows[0], "p95")) <= 0 {
		t.Errorf("quantiles must be positive: %v", rows[0])
	}
	if trHas(rows[0], "p99") {
		t.Error("p99 is deliberately omitted")
	}
}

func TestPathsLimitAppliesAfterGrouping(t *testing.T) {
	s, j := trGet(t, "/api/app/app-a/traffic/paths?"+trRange+"&limit=1")
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	if len(rows) != 1 {
		t.Fatalf("len %d", len(rows))
	}
	trInt(t, trAt(rows[0], "requests"), 22, "the limit must cut the grouped top-N, not the raw bucket rows")
}

func TestBreakdownSumsAcrossBucketsSortsAndLimits(t *testing.T) {
	s, j := trGet(t, "/api/app/app-a/traffic/breakdown/country?"+trRange)
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	if len(rows) != 3 {
		t.Fatalf("len %d", len(rows))
	}
	trStr(t, trAt(rows[0], "value"), "FR")
	trInt(t, trAt(rows[0], "requests"), 10)
	trStr(t, trAt(rows[1], "value"), "US")
	trInt(t, trAt(rows[1], "requests"), 9)
	trInt(t, trAt(rows[1], "bytes_out"), 900)
	trStr(t, trAt(rows[2], "value"), "DE")

	s, j = trGet(t, "/api/app/app-a/traffic/breakdown/country?"+trRange+"&limit=2")
	trStatus(t, s, http.StatusOK)
	rows = trArr(t, j)
	if len(rows) != 2 {
		t.Fatalf("len %d", len(rows))
	}
	trStr(t, trAt(rows[0], "value"), "FR")
	trStr(t, trAt(rows[1], "value"), "US")
}

func TestUnknownDimensionReturnsAnEmptyArray(t *testing.T) {
	s, j := trGet(t, "/api/app/app-a/traffic/breakdown/nosuch?"+trRange)
	trStatus(t, s, http.StatusOK)
	trJSON(t, j, `[]`)
}

func TestServerOverviewMergesAcrossAllApps(t *testing.T) {
	s, j := trGet(t, "/api/traffic/overview?"+trRange)
	trStatus(t, s, http.StatusOK)
	trInt(t, trAt(j, "requests"), 47)
	trInt(t, trAt(j, "bytes_in"), 470)
	trInt(t, trAt(j, "bytes_out"), 4700)
	trInt(t, trAt(j, "status", "s2xx"), 41, "36 (app-a) + 5 (app-b)")
	trInt(t, trAt(j, "status", "s3xx"), 3)
	trInt(t, trAt(j, "status", "s4xx"), 3)
	trInt(t, trAt(j, "status", "s5xx"), 0)
	if uniq := trUint(t, trAt(j, "unique_visitors")); uniq < 712 || uniq > 788 {
		t.Errorf("unique_visitors was %d", uniq)
	}
}

func TestServerPathsKeepAppsSeparateWithPerAppAttribution(t *testing.T) {
	s, j := trGet(t, "/api/traffic/paths?"+trRange)
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	if len(rows) != 3 {
		t.Fatalf("/a is not merged across apps: len %d", len(rows))
	}
	trStr(t, trAt(rows[0], "path"), "/b", "app-a's 22 still leads")
	trStr(t, trAt(rows[0], "app"), "app-a")
	trInt(t, trAt(rows[0], "requests"), 22)

	trStr(t, trAt(rows[1], "path"), "/a")
	trStr(t, trAt(rows[1], "app"), "app-a")
	trInt(t, trAt(rows[1], "requests"), 8)

	trStr(t, trAt(rows[2], "path"), "/a")
	trStr(t, trAt(rows[2], "app"), "app-b")
	trInt(t, trAt(rows[2], "requests"), 4, "app-b's /a stays its own row, attributed to app-b")
}

func TestServerBreakdownMergesADimensionAcrossApps(t *testing.T) {
	s, j := trGet(t, "/api/traffic/breakdown/country?"+trRange)
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	if len(rows) != 3 {
		t.Fatalf("len %d", len(rows))
	}
	trStr(t, trAt(rows[0], "value"), "US", "9 (app-a) + 6 (app-b) = 15 leads")
	trInt(t, trAt(rows[0], "requests"), 15)
	trStr(t, trAt(rows[1], "value"), "FR")
	trInt(t, trAt(rows[1], "requests"), 10)
	trStr(t, trAt(rows[2], "value"), "DE")
}

func TestServerBreakdownUnknownDimensionIsEmpty(t *testing.T) {
	s, j := trGet(t, "/api/traffic/breakdown/nosuch?"+trRange)
	trStatus(t, s, http.StatusOK)
	trJSON(t, j, `[]`)
}

func TestEveryEndpoint404sWhenAnalyticsIsDisabled(t *testing.T) {
	for _, uri := range []string{
		"/api/traffic/apps",
		"/api/app/app-a/traffic/overview",
		"/api/app/app-a/traffic/paths",
		"/api/app/app-a/traffic/breakdown/country",
		"/api/traffic/overview",
		"/api/traffic/paths",
		"/api/traffic/breakdown/country",
		"/api/traffic/attribution",
		"/api/traffic/dashboard",
		"/api/app/app-a/traffic/dashboard",
	} {
		s, j := getJSON(t, testState(t, memoryStore(t), nil), uri)
		trStatus(t, s, http.StatusNotFound, uri)
		trStr(t, trAt(j, "error"), "traffic analytics not enabled", uri)
	}
}

func TestMalformedBoundsAndLimitsAreRejected(t *testing.T) {
	for _, uri := range []string{
		"/api/app/app-a/traffic/overview?from=bogus",
		"/api/app/app-a/traffic/paths?to=bogus",
		"/api/app/app-a/traffic/paths?limit=abc",
		"/api/app/app-a/traffic/breakdown/country?limit=0",
	} {
		s, _ := trGet(t, uri)
		trStatus(t, s, http.StatusBadRequest, uri)
	}
}

func TestEmptyQueryValuesFallBackToDefaults(t *testing.T) {
	s, j := trGet(t, "/api/app/app-a/traffic/paths?"+trRange+"&limit=")
	trStatus(t, s, http.StatusOK)
	if n := len(trArr(t, j)); n != 2 {
		t.Errorf("an empty limit must fall back to the default, not cap at 0: len %d", n)
	}
	s, _ = trGet(t, "/api/app/app-a/traffic/paths?from=&to=&limit=")
	trStatus(t, s, http.StatusOK, "empty bounds must default, not 400")
}

func TestADayWideQuerySeesDataTheHourlyCompactionHasAlreadySwept(t *testing.T) {
	const hours, perHour int64 = 24, 10
	const start int64 = 1_699_920_000_000 // 2023-11-14T00:00:00Z

	a := memoryAnalytics(t)
	var rows []store.StatsRow
	for h := range hours {
		rows = append(rows, trStats(start+h*hourMs, "app-a", "h1", perHour, trDigest(trRamp(1, 10)...), trUniques(0, 10)))
	}
	trMust(t, a.FlushWindow(rows, nil, nil))

	now := start + hours*hourMs + hourMs
	_, err := traffic.Compact1mTo1h(a, now, 50)
	trMust(t, err)
	left, err := a.StatsRange(store.TierM1, "app-a", start, now)
	trMust(t, err)
	if len(left) != 0 {
		t.Fatal("compaction must have emptied the 1m tier — that premise is the whole bug")
	}

	s, j := trWith(t, a, "/api/app/app-a/traffic/overview?from=2023-11-14T00:00:00Z&to=2023-11-15T00:00:00Z")
	trStatus(t, s, http.StatusOK)
	trInt(t, trAt(j, "requests"), hours*perHour, "the union's 1h read must surface the data compaction moved out of 1m")
}

const (
	trWideFrom     int64 = 1_699_920_000_000 // 2023-11-14T00:00:00Z
	trWideBuckets  int64 = 119
	trWideRange          = "from=2023-11-14T00:00:00Z&to=2023-11-14T01:59:00Z"
	trWidePaths    int64 = 40
	trCoarseBucket int64 = 29 * 24
	trCoarseRange        = "from=2023-11-14T00:00:00Z&to=2023-12-13T00:00:00Z"
	trCoarsePaths  int64 = 150
)

func TestAFullWidth1mWindowIsNotTruncatedByTheScanLimit(t *testing.T) {
	a := memoryAnalytics(t)
	latency := trDigest(5.0)
	rows := make([]store.PathRow, 0, trWideBuckets*trWidePaths)
	for b := range trWideBuckets {
		for p := range trWidePaths {
			rows = append(rows, trPath(trWideFrom+b*60_000, "app-a", fmt.Sprintf("/p%d", p), 1, latency))
		}
	}
	trMust(t, a.FlushWindow(nil, rows, nil))

	s, j := trWith(t, a, "/api/app/app-a/traffic/paths?"+trWideRange+"&limit=1000")
	trStatus(t, s, http.StatusOK)
	out := trArr(t, j)
	if int64(len(out)) != trWidePaths {
		t.Fatalf("every path must survive: len %d", len(out))
	}
	for _, row := range out {
		trInt(t, trAt(row, "requests"), trWideBuckets, trAt(row, "path"), " lost buckets to truncation")
	}
}

func TestACompacted1hWindowIsNotTruncatedByTheScanLimit(t *testing.T) {
	a := memoryAnalytics(t)
	latency := trDigest(5.0)
	rows := make([]store.PathRow, 0, trCoarseBucket*trCoarsePaths)
	for b := range trCoarseBucket {
		for p := range trCoarsePaths {
			rows = append(rows, trPath(trWideFrom+b*hourMs, "app-a", fmt.Sprintf("/p%d", p), 1, latency))
		}
	}
	trMust(t, a.WriteRows(store.TierH1, nil, rows, nil))
	if int64(len(rows)) <= trCoarseBucket*51 {
		t.Fatal("the fixture must exceed a topn-sized budget to be a regression test")
	}
	if len(rows) <= 100_000 {
		t.Fatal("…and the old fixed 100_000-row budget too")
	}

	s, j := trWith(t, a, "/api/app/app-a/traffic/paths?"+trCoarseRange+"&limit=1000")
	trStatus(t, s, http.StatusOK)
	out := trArr(t, j)
	if int64(len(out)) != trCoarsePaths {
		t.Fatalf("every path must survive: len %d", len(out))
	}
	for _, row := range out {
		trInt(t, trAt(row, "requests"), trCoarseBucket, trAt(row, "path"), " lost buckets to truncation")
	}
}

func TestTopPathsMergesTheLatenciesOfEveryBucket(t *testing.T) {
	out := topPaths([]store.PathRow{
		trPath(trBucket, "app-a", "/a", 1, trDigest(trRamp(1, 50)...)),
		trPath(trBucket+60_000, "app-a", "/a", 1, trDigest(trRamp(51, 100)...)),
		trPath(trBucket+120_000, "app-a", "/a", 1, trDigest(trRamp(101, 150)...)),
		trPath(trBucket+180_000, "app-a", "/a", 1, trDigest(trRamp(151, 200)...)),
	}, 10)
	if len(out) != 1 {
		t.Fatalf("len %d", len(out))
	}
	if p50 := float64(out[0].P50); p50 < 90 || p50 > 112 {
		t.Errorf("p50 was %v, which is not the median of 1..=200", p50)
	}
	if p95 := float64(out[0].P95); p95 < 180 || p95 > 200 {
		t.Errorf("p95 was %v, which is not the p95 of 1..=200", p95)
	}
}

func TestAnUnboundedRangeSeesFresh1mDataImmediately(t *testing.T) {
	s, j := trGet(t, "/api/app/app-a/traffic/paths")
	trStatus(t, s, http.StatusOK)
	if n := len(trArr(t, j)); n != 2 {
		t.Errorf("freshly flushed 1m rows must show without waiting for compaction: len %d", n)
	}

	a := trSeeded(t)
	trMust(t, a.WriteRows(store.TierD1, nil, []store.PathRow{trPath(0, "app-a", "/c", 5, trDigest(trRamp(1, 10)...))}, nil))
	s, j = trWith(t, a, "/api/app/app-a/traffic/paths")
	trStatus(t, s, http.StatusOK)
	var paths []string
	for _, r := range trArr(t, j) {
		p, _ := trAt(r, "path").(string)
		paths = append(paths, p)
	}
	if !slices.Contains(paths, "/a") || !slices.Contains(paths, "/b") || !slices.Contains(paths, "/c") {
		t.Errorf("1m (/a, /b) and 1d (/c) rows must all appear: %v", paths)
	}
}

func trSrow(bucket, s2xx, s3xx, s4xx, s5xx int64) store.StatsRow {
	return store.StatsRow{Bucket: bucket, App: "a", Host: "h", S2xx: s2xx, S3xx: s3xx, S4xx: s4xx, S5xx: s5xx}
}

func TestResolveSeriesMapsRangeToWidthAndCount(t *testing.T) {
	for _, c := range []struct {
		raw   string
		width int64
		count int
	}{{"", hourMs, 24}, {"24h", hourMs, 24}, {"7d", dayMs, 7}, {"30d", dayMs, 30}} {
		w, n, resp := resolveSeries(c.raw)
		if resp != nil || w != c.width || n != c.count {
			t.Errorf("%q: (%d, %d, %v)", c.raw, w, n, resp)
		}
	}
	if _, _, resp := resolveSeries("bogus"); resp == nil {
		t.Error("bogus must be rejected")
	}
}

func TestTierReadsForExcludesDailyAtHourlyWidth(t *testing.T) {
	hourly := tierReadsFor(hourMs, 0, hourMs)
	if len(hourly) != 2 || hourly[0].tier != store.TierM1 || hourly[1].tier != store.TierH1 {
		t.Errorf("hourly %v", hourly)
	}
	daily := tierReadsFor(dayMs, 0, dayMs)
	if len(daily) != 3 || daily[2].tier != store.TierD1 {
		t.Errorf("daily %v", daily)
	}
}

func TestAggregateSeriesZeroFillsSumsAndDropsOutOfRange(t *testing.T) {
	now := 5*hourMs + 1234
	out := aggregateSeries([]store.StatsRow{
		trSrow(4*hourMs+30_000, 10, 1, 0, 0),
		trSrow(4*hourMs+90_000, 5, 0, 2, 0),
		trSrow(5*hourMs, 7, 0, 0, 3),
		trSrow(2*hourMs, 99, 99, 99, 99),
	}, now, hourMs, 3)

	if len(out) != 3 {
		t.Fatalf("len %d", len(out))
	}
	want := []struct{ bucket, s2, s3, s4, s5 int64 }{
		{3 * hourMs, 0, 0, 0, 0},
		{4 * hourMs, 15, 1, 2, 0},
		{5 * hourMs, 7, 0, 0, 3},
	}
	for i, w := range want {
		b := out[i]
		if b.Bucket != w.bucket || b.S2xx != w.s2 || b.S3xx != w.s3 || b.S4xx != w.s4 || b.S5xx != w.s5 {
			t.Errorf("bucket %d: got %+v, want %+v", i, b, w)
		}
	}
}

func TestAggregateSeriesSumsCountersAndMergesSketchesPerBucket(t *testing.T) {
	now := 5*hourMs + 1234
	out := aggregateSeries([]store.StatsRow{
		trStats(4*hourMs+30_000, "a", "h", 10, trDigest(trRamp(1, 200)...), trUniques(0, 100)),
		trStats(4*hourMs+90_000, "a", "h", 5, trDigest(trRamp(1, 200)...), trUniques(100, 200)),
	}, now, hourMs, 3)

	if out[0].Requests != 0 || out[0].UniqueVisitors != 0 || out[0].P95 != 0 {
		t.Errorf("empty bucket %+v", out[0])
	}
	b := out[1]
	if b.Requests != 15 || b.BytesIn != 150 || b.BytesOut != 1500 {
		t.Errorf("counters %+v", b)
	}
	if b.UniqueVisitors < 188 || b.UniqueVisitors > 212 {
		t.Errorf("unique_visitors was %d", b.UniqueVisitors)
	}
	if p95 := float64(b.P95); p95 < 180 || p95 > 200 {
		t.Errorf("p95 was %v", p95)
	}
}

func TestServerSeriesIsFixedLengthAndZeroFilled(t *testing.T) {
	s, j := trGet(t, "/api/traffic/series?range=7d")
	trStatus(t, s, http.StatusOK)
	arr := trArr(t, j)
	if len(arr) != 7 {
		t.Fatalf("len %d", len(arr))
	}
	for _, b := range arr {
		if !trIsInt(trAt(b, "bucket")) {
			t.Errorf("bucket not i64: %v", b)
		}
		for _, k := range []string{"s2xx", "s3xx", "s4xx", "s5xx"} {
			trInt(t, trAt(b, k), 0, k)
		}
	}
}

func TestServerSeriesDefaultsTo24HourlyBuckets(t *testing.T) {
	s, j := trGet(t, "/api/traffic/series")
	trStatus(t, s, http.StatusOK)
	if n := len(trArr(t, j)); n != 24 {
		t.Errorf("len %d", n)
	}
}

func TestAppSeriesIsFixedLength(t *testing.T) {
	s, j := trGet(t, "/api/app/app-a/traffic/series?range=30d")
	trStatus(t, s, http.StatusOK)
	if n := len(trArr(t, j)); n != 30 {
		t.Errorf("len %d", n)
	}
}

func TestSeriesRejectsUnknownRange(t *testing.T) {
	s, _ := trGet(t, "/api/traffic/series?range=bogus")
	trStatus(t, s, http.StatusBadRequest)
}

func TestSeries404WhenAnalyticsDisabled(t *testing.T) {
	s, _ := getJSON(t, testState(t, memoryStore(t), nil), "/api/traffic/series")
	trStatus(t, s, http.StatusNotFound)
}

func TestServerDashboardBundlesEveryMember(t *testing.T) {
	s, j := trGet(t, "/api/traffic/dashboard?"+trRange)
	trStatus(t, s, http.StatusOK)

	trInt(t, trAt(j, "overview", "requests"), 47)
	trInt(t, trAt(j, "overview", "status", "s2xx"), 41)

	paths := trArr(t, trAt(j, "paths"))
	if len(paths) != 3 {
		t.Fatalf("paths len %d", len(paths))
	}
	trStr(t, trAt(paths[0], "path"), "/b")
	trInt(t, trAt(paths[0], "requests"), 22)

	bds := trAt(j, "breakdowns")
	for _, dim := range dashboardDimensions {
		if _, isArr := trAt(bds, dim).([]any); !isArr {
			t.Errorf("breakdown '%s' missing", dim)
		}
	}
	country := trArr(t, trAt(bds, "country"))
	trStr(t, trAt(country, 0, "value"), "US")
	trInt(t, trAt(country, 0, "requests"), 15)

	if n := len(trArr(t, trAt(j, "series"))); n != 24 {
		t.Errorf("series len %d", n)
	}
	if !trHas(j, "attribution") || trAt(j, "attribution") != nil {
		t.Error("attribution must be null")
	}

	apps := trArr(t, trAt(j, "apps"))
	if len(apps) != 2 {
		t.Fatalf("apps len %d", len(apps))
	}
	trStr(t, trAt(apps[0], "uuid"), "app-a")
	trInt(t, trAt(apps[0], "overview", "requests"), 40)
	trStr(t, trAt(apps[1], "uuid"), "app-b")
	trInt(t, trAt(apps[1], "overview", "requests"), 7)
}

func TestAppDashboardFiltersAndOmitsLeaderboard(t *testing.T) {
	s, j := trGet(t, "/api/app/app-a/traffic/dashboard?"+trRange)
	trStatus(t, s, http.StatusOK)

	trInt(t, trAt(j, "overview", "requests"), 40)
	for _, p := range trArr(t, trAt(j, "paths")) {
		trStr(t, trAt(p, "app"), "app-a")
	}
	var us any
	for _, e := range trArr(t, trAt(j, "breakdowns", "country")) {
		if trAt(e, "value") == "US" {
			us = e
			break
		}
	}
	if us == nil {
		t.Fatal("US present")
	}
	trInt(t, trAt(us, "requests"), 9, "country breakdown filtered to app-a")
	if n := len(trArr(t, trAt(j, "series"))); n != 24 {
		t.Errorf("series len %d", n)
	}
	if trHas(j, "apps") {
		t.Error("apps must be omitted for per-app")
	}
}

func TestDashboardEmptyRangeIsZeroedNot404(t *testing.T) {
	s, j := trGet(t, "/api/traffic/dashboard?from=2000-01-01T00:00:00Z&to=2000-01-02T00:00:00Z")
	trStatus(t, s, http.StatusOK)
	trInt(t, trAt(j, "overview", "requests"), 0)
	if n := len(trArr(t, trAt(j, "paths"))); n != 0 {
		t.Errorf("paths len %d", n)
	}
	if n := len(trArr(t, trAt(j, "breakdowns", "country"))); n != 0 {
		t.Errorf("country len %d", n)
	}
	if n := len(trArr(t, trAt(j, "series"))); n != 24 {
		t.Errorf("series len %d", n)
	}
	if n := len(trArr(t, trAt(j, "apps"))); n != 0 {
		t.Errorf("apps len %d", n)
	}
}

func TestDashboardHonorsLimitsAndRange(t *testing.T) {
	s, j := trGet(t, "/api/traffic/dashboard?"+trRange+"&paths_limit=1&apps_limit=1&range=7d")
	trStatus(t, s, http.StatusOK)
	if n := len(trArr(t, trAt(j, "paths"))); n != 1 {
		t.Errorf("paths_limit=1: len %d", n)
	}
	if n := len(trArr(t, trAt(j, "apps"))); n != 1 {
		t.Errorf("apps_limit=1: len %d", n)
	}
	if n := len(trArr(t, trAt(j, "series"))); n != 7 {
		t.Errorf("range=7d: len %d", n)
	}

	s, _ = trGet(t, "/api/traffic/dashboard?"+trRange+"&paths_limit=&breakdown_limit=&apps_limit=")
	trStatus(t, s, http.StatusOK, "empty limits must default, not 400")
}

func TestDashboardRejectsMalformedKnobs(t *testing.T) {
	for _, uri := range []string{
		"/api/traffic/dashboard?from=bogus",
		"/api/traffic/dashboard?paths_limit=0",
		"/api/traffic/dashboard?breakdown_limit=abc",
		"/api/traffic/dashboard?apps_limit=0",
		"/api/traffic/dashboard?range=bogus",
	} {
		s, _ := trGet(t, uri)
		trStatus(t, s, http.StatusBadRequest, uri)
	}
}

func TestAppDashboardIgnoresInvalidAppsLimit(t *testing.T) {
	s, j := trGet(t, "/api/app/app-a/traffic/dashboard?"+trRange+"&apps_limit=0")
	trStatus(t, s, http.StatusOK)
	if trHas(j, "apps") {
		t.Error("apps must be omitted")
	}
}

func TestResourceOverviewUnionsVisitorsAndMergesLatencyAcrossKeys(t *testing.T) {
	s, j := trGetRes(t, "/api/resource/res/traffic/overview?"+trRange)
	trStatus(t, s, http.StatusOK)
	trInt(t, trAt(j, "requests"), 40, "res 10 + res-web 30; resx excluded")
	trInt(t, trAt(j, "bytes_in"), 400)
	trInt(t, trAt(j, "status", "s2xx"), 36)
	trInt(t, trAt(j, "unique_visitors"), 1, "one IP on two keys is one visitor")

	var summed uint64
	for _, key := range []string{"res", "res-web"} {
		_, a := trGetRes(t, "/api/app/"+key+"/traffic/overview?"+trRange)
		summed += trUint(t, trAt(a, "unique_visitors"))
	}
	if summed != 2 {
		t.Errorf("the per-key sum double-counts the visitor: %d", summed)
	}

	if p50 := trF64(t, trAt(j, "latency", "p50")); p50 < 90 || p50 > 110 {
		t.Errorf("p50 %v", p50)
	}
	if p99 := trF64(t, trAt(j, "latency", "p99")); p99 < 190 || p99 > 200 {
		t.Errorf("p99 %v", p99)
	}
}

func TestResourcePathsKeepTheRealAppKey(t *testing.T) {
	s, j := trGetRes(t, "/api/resource/res/traffic/paths?"+trRange)
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	if len(rows) != 2 {
		t.Fatalf("%v", j)
	}
	trStr(t, trAt(rows[0], "app"), "res-web")
	trStr(t, trAt(rows[0], "path"), "/")
	trInt(t, trAt(rows[0], "requests"), 7)
	trStr(t, trAt(rows[1], "app"), "res")
	trInt(t, trAt(rows[1], "requests"), 6, "res `/` summed across buckets")
}

func TestResourceBreakdownMergesValuesAcrossKeys(t *testing.T) {
	s, j := trGetRes(t, "/api/resource/res/traffic/breakdown/country?"+trRange)
	trStatus(t, s, http.StatusOK)
	trJSON(t, j, `[{"value":"US","requests":9,"bytes_out":900},{"value":"DE","requests":3,"bytes_out":300}]`)
}

func TestResourceSeriesUnionsVisitorsPerBucket(t *testing.T) {
	a := memoryAnalytics(t)
	bucket := floorTo(nowMs(), minuteMs)
	trMust(t, a.FlushWindow([]store.StatsRow{
		trStats(bucket, "res", "h1", 10, trDigest(trRamp(1, 10)...), trUniques(5, 6)),
		trStats(bucket, "res-web", "h2", 20, trDigest(trRamp(1, 10)...), trUniques(5, 6)),
		trStats(bucket, "resx", "h1", 500, trDigest(trRamp(1, 10)...), trUniques(100, 200)),
	}, nil, nil))
	s, j := trWith(t, a, "/api/resource/res/traffic/series")
	trStatus(t, s, http.StatusOK)
	buckets := trArr(t, j)
	if len(buckets) != 24 {
		t.Fatalf("len %d", len(buckets))
	}
	var hit []any
	for _, b := range buckets {
		if n, _ := trAt(b, "requests").(json.Number); n.String() != "0" {
			hit = append(hit, b)
		}
	}
	if len(hit) != 1 {
		t.Fatalf("%v", j)
	}
	trInt(t, trAt(hit[0], "requests"), 30)
	trInt(t, trAt(hit[0], "unique_visitors"), 1)
}

// trShape lists every JSON object key path, so two payloads compare by shape.
func trShape(v any, prefix string, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			p := prefix + "." + k
			*out = append(*out, p)
			trShape(child, p, out)
		}
	case []any:
		if len(x) > 0 {
			trShape(x[0], prefix+"[]", out)
		}
	}
}

func TestResourceDashboardHasTheAppDashboardShape(t *testing.T) {
	s, r := trGetRes(t, "/api/resource/res/traffic/dashboard?"+trRange+"&apps_limit=0")
	trStatus(t, s, http.StatusOK, "apps_limit is ignored, like per-app")
	s, a := trGetRes(t, "/api/app/res/traffic/dashboard?"+trRange)
	trStatus(t, s, http.StatusOK)

	var rs, as []string
	trShape(r, "", &rs)
	trShape(a, "", &as)
	slices.Sort(rs)
	slices.Sort(as)
	if !slices.Equal(rs, as) {
		t.Errorf("shapes differ:\n%v\n%v", rs, as)
	}
	if trHas(r, "apps") {
		t.Error("apps must be omitted")
	}

	trInt(t, trAt(r, "overview", "requests"), 40)
	trInt(t, trAt(r, "overview", "unique_visitors"), 1)
	if n := len(trArr(t, trAt(r, "paths"))); n != 2 {
		t.Errorf("paths len %d", n)
	}
	trInt(t, trAt(r, "breakdowns", "country", 0, "requests"), 9)
	if n := len(trArr(t, trAt(r, "series"))); n != 24 {
		t.Errorf("series len %d", n)
	}
}

func TestResourceRoutesAnswer200ForAUuidWithoutData(t *testing.T) {
	for _, uri := range []string{
		"/api/resource/nodata/traffic/overview",
		"/api/resource/nodata/traffic/paths",
		"/api/resource/nodata/traffic/breakdown/country",
		"/api/resource/nodata/traffic/series",
		"/api/resource/nodata/traffic/dashboard",
	} {
		s, _ := trGetRes(t, uri)
		trStatus(t, s, http.StatusOK, uri)
	}
	_, j := trGetRes(t, "/api/resource/nodata/traffic/overview")
	trInt(t, trAt(j, "requests"), 0)
}

func TestResourceUuidWildcardsAreLiteral(t *testing.T) {
	for _, uuid := range []string{"re%25", "re_", "re%5C", "r%25-web"} {
		s, j := trGetRes(t, "/api/resource/"+uuid+"/traffic/overview?"+trRange)
		trStatus(t, s, http.StatusOK, uuid)
		trInt(t, trAt(j, "requests"), 0, uuid)
	}
}

func TestResourceRoutesValidateLikeTheAppRoutes(t *testing.T) {
	st := testState(t, memoryStore(t), trSeededResource(t))
	for _, suffix := range []string{
		"overview?from=bogus",
		"paths?to=bogus",
		"paths?limit=abc",
		"breakdown/country?limit=0",
		"series?range=bogus",
		"dashboard?paths_limit=0",
		"dashboard?range=bogus",
		"overview?from=&to=",
		"paths?limit=",
		"dashboard?apps_limit=abc",
	} {
		for _, uuid := range []string{"res", "%FF", "a%2Fb"} {
			app, _ := getJSON(t, st, "/api/app/"+uuid+"/traffic/"+suffix)
			res, _ := getJSON(t, st, "/api/resource/"+uuid+"/traffic/"+suffix)
			trStatus(t, res, app, uuid, " ", suffix)
		}
	}
	app, _ := getJSON(t, st, "/api/app//traffic/overview")
	res, _ := getJSON(t, st, "/api/resource//traffic/overview")
	trStatus(t, res, app, "empty segment")

	s, _ := getJSON(t, st, "/api/resource/%FF/traffic/overview")
	trStatus(t, s, http.StatusBadRequest)

	rec := do(Router(st), http.MethodGet, "/api/resource/res/traffic/overview", nil)
	trStatus(t, rec.Code, http.StatusUnauthorized)

	for _, uri := range []string{
		"/api/resource/res/traffic/overview",
		"/api/resource/res/traffic/paths",
		"/api/resource/res/traffic/breakdown/country",
		"/api/resource/res/traffic/series",
		"/api/resource/res/traffic/dashboard",
	} {
		s, j := getJSON(t, testState(t, memoryStore(t), nil), uri)
		trStatus(t, s, http.StatusNotFound, uri)
		trStr(t, trAt(j, "error"), "traffic analytics not enabled", uri)
	}
}

func TestCityBreakdownHasCoordinatesOnlyWhereTheyAreKnown(t *testing.T) {
	s, j := trGetCities(t, "/api/app/app-a/traffic/breakdown/city?"+trRange)
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	if len(rows) != 3 {
		t.Fatalf("len %d", len(rows))
	}
	trStr(t, trAt(rows[0], "value"), "DE|BE|Berlin")
	trInt(t, trAt(rows[0], "requests"), 9)
	trFloat(t, trAt(rows[0], "lat"), 52.52)
	trFloat(t, trAt(rows[0], "lon"), 13.405)

	trStr(t, trAt(rows[1], "value"), "SG||Singapore")
	if trHas(rows[1], "lat") || trHas(rows[1], "lon") {
		t.Errorf("no coordinates expected: %v", rows[1])
	}
	trStr(t, trAt(rows[2], "value"), "__other__")
	if trHas(rows[2], "lat") {
		t.Errorf("no coordinates expected: %v", rows[2])
	}
}

func TestServerCityBreakdownMergesAppsAndHasCoordinates(t *testing.T) {
	s, j := trGetCities(t, "/api/traffic/breakdown/city?"+trRange)
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	trStr(t, trAt(rows, 0, "value"), "DE|BE|Berlin")
	trInt(t, trAt(rows, 0, "requests"), 15)
	trFloat(t, trAt(rows, 0, "lat"), 52.52)
}

func TestResourceCityBreakdownHasCoordinates(t *testing.T) {
	s, j := trGetCities(t, "/api/resource/app-a/traffic/breakdown/city?"+trRange)
	trStatus(t, s, http.StatusOK)
	trStr(t, trAt(j, 0, "value"), "DE|BE|Berlin")
	trFloat(t, trAt(j, 0, "lat"), 52.52)
}

func TestDashboardsBundleTheCityBreakdownWithCoordinates(t *testing.T) {
	for _, uri := range []string{
		"/api/traffic/dashboard?" + trRange,
		"/api/app/app-a/traffic/dashboard?" + trRange,
		"/api/resource/app-a/traffic/dashboard?" + trRange,
	} {
		s, j := trGetCities(t, uri)
		trStatus(t, s, http.StatusOK, uri)
		city := trArr(t, trAt(j, "breakdowns", "city"))
		trStr(t, trAt(city, 0, "value"), "DE|BE|Berlin", uri)
		trFloat(t, trAt(city, 0, "lat"), 52.52, uri)
		trFloat(t, trAt(city, 0, "lon"), 13.405, uri)
	}
}

func TestOtherDimensionsHaveNoCoordinateKeys(t *testing.T) {
	s, j := trGetCities(t, "/api/app/app-a/traffic/breakdown/country?"+trRange)
	trStatus(t, s, http.StatusOK)
	for _, row := range trArr(t, j) {
		if trHas(row, "lat") || trHas(row, "lon") {
			t.Errorf("coordinates on a country row: %v", row)
		}
	}
}

func TestCityBreakdownIsEmptyWhenThereAreNoCityRows(t *testing.T) {
	s, j := trGet(t, "/api/app/app-a/traffic/breakdown/city?"+trRange)
	trStatus(t, s, http.StatusOK)
	if n := len(trArr(t, j)); n != 0 {
		t.Errorf("len %d", n)
	}
}

var trDashboardDims = []string{
	"country", "city", "referer", "browser", "os", "device",
	"protocol", "cache", "status", "agent", "ip", "useragent",
}

// 2023-11-01 .. 2023-11-15: covers the 1m, 1h and 1d rows of trSeededAllDims.
const trAllTiersRange = "from=2023-11-01T00:00:00Z&to=2023-11-15T00:00:00Z"

// trSeededAllDims: every dashboard dimension plus `method` in all three
// tiers. Resource r_1 owns r_1 and r_1-web; rx1-web and r_1x do not.
func trSeededAllDims(t *testing.T) *store.AnalyticsStore {
	t.Helper()
	const h1Bucket int64 = 1_699_992_000_000 // 2023-11-14T20:00:00Z
	const d1Bucket int64 = 1_699_747_200_000 // 2023-11-12T00:00:00Z
	a := memoryAnalytics(t)
	row := func(bucket int64, app, dim, value string, requests int64) store.BreakdownRow {
		return store.BreakdownRow{Bucket: bucket, App: app, Dimension: dim, Value: value, Requests: requests, BytesOut: requests * 7}
	}
	var m1, h1, d1 []store.BreakdownRow
	for _, dim := range append(slices.Clone(trDashboardDims), "method") {
		top := "top"
		if dim == "city" {
			top = "DE|BE|Berlin"
		}
		m1 = append(m1, row(trBucket, "r_1", dim, top, 10), row(trBucket, "r_1", dim, "a", 3), row(trBucket, "r_1", dim, "__other__", 6))
		h1 = append(h1, row(h1Bucket, "r_1-web", dim, "a", 2), row(h1Bucket, "r_1-web", dim, "c", 5), row(h1Bucket, "r_1-web", dim, "b", 5))
		d1 = append(d1, row(d1Bucket, "rx1-web", dim, "b", 100), row(d1Bucket, "r_1x", dim, "c", 100), row(d1Bucket, "r_1", dim, "z", 1))
	}
	trMust(t, a.FlushWindow(nil, nil, m1))
	trMust(t, a.WriteRows(store.TierH1, nil, nil, h1))
	trMust(t, a.WriteRows(store.TierD1, nil, nil, d1))
	trMust(t, a.RecordCityCoords([]store.CityCoordRow{
		{Value: "DE|BE|Berlin", Lat: 52.52, Lon: 13.405},
		{Value: "b", Lat: 1.5, Lon: -2.5},
	}))
	return a
}

func TestDashboardBreakdownsEqualTheSingleDimensionEndpoints(t *testing.T) {
	st := testState(t, memoryStore(t), trSeededAllDims(t))
	for _, pair := range [][2]string{
		{"/api/traffic/dashboard", "/api/traffic/breakdown"},
		{"/api/app/r_1/traffic/dashboard", "/api/app/r_1/traffic/breakdown"},
		{"/api/resource/r_1/traffic/dashboard", "/api/resource/r_1/traffic/breakdown"},
	} {
		dashboard, single := pair[0], pair[1]
		for _, limit := range []int{3, 50} {
			s, j := getJSON(t, st, fmt.Sprintf("%s?%s&breakdown_limit=%d", dashboard, trAllTiersRange, limit))
			trStatus(t, s, http.StatusOK)
			bds, _ := trAt(j, "breakdowns").(map[string]any)
			if len(bds) != len(trDashboardDims) {
				t.Errorf("%s: %d breakdowns", dashboard, len(bds))
			}
			for _, dim := range trDashboardDims {
				s, want := getJSON(t, st, fmt.Sprintf("%s/%s?%s&limit=%d", single, dim, trAllTiersRange, limit))
				trStatus(t, s, http.StatusOK)
				if len(trArr(t, want)) == 0 {
					t.Errorf("%s/%s is empty", single, dim)
				}
				if !reflect.DeepEqual(bds[dim], want) {
					t.Errorf("%s %s limit=%d: got %v, want %v", dashboard, dim, limit, bds[dim], want)
				}
			}
		}
	}

	_, j := getJSON(t, st, "/api/resource/r_1/traffic/dashboard?"+trAllTiersRange+"&breakdown_limit=3")
	trJSON(t, trAt(j, "breakdowns", "country"), `[
		{"value":"top","requests":10,"bytes_out":70},
		{"value":"__other__","requests":6,"bytes_out":42},
		{"value":"a","requests":5,"bytes_out":35}]`)
	trJSON(t, trAt(j, "breakdowns", "city", 0),
		`{"value":"DE|BE|Berlin","requests":10,"bytes_out":70,"lat":52.52,"lon":13.405}`)

	_, j = getJSON(t, st, "/api/traffic/dashboard?"+trAllTiersRange+"&breakdown_limit=2")
	trJSON(t, trAt(j, "breakdowns", "city"), `[
		{"value":"b","requests":105,"bytes_out":735,"lat":1.5,"lon":-2.5},
		{"value":"c","requests":105,"bytes_out":735}]`)
}
