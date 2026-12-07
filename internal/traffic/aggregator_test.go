package traffic

import (
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic/parser"
	"github.com/coollabsio/sentinel/internal/traffic/sketches"
)

func baseEvent() *parser.RequestEvent {
	return &parser.RequestEvent{
		App: "app-1", Host: "example.com", Method: "GET", Path: "/",
		Status: 200, BytesOut: 100, DurationMs: 10, Protocol: "HTTP/1.1", Scheme: "https",
	}
}

func newAgg(topn int) *Aggregator { return NewAggregator(topn, config.IPModeFull) }

func rowsOf(r WindowRollup, dim string) []store.BreakdownRow {
	var out []store.BreakdownRow
	for _, b := range r.Breakdown {
		if b.Dimension == dim {
			out = append(out, b)
		}
	}
	return out
}

func findRow(t *testing.T, rows []store.BreakdownRow, value string) store.BreakdownRow {
	t.Helper()
	for _, r := range rows {
		if r.Value == value {
			return r
		}
	}
	t.Fatalf("no row %q in %+v", value, rows)
	return store.BreakdownRow{}
}

func findPath(t *testing.T, rows []store.PathRow, path string) store.PathRow {
	t.Helper()
	for _, r := range rows {
		if r.Path == path {
			return r
		}
	}
	t.Fatalf("no path %q", path)
	return store.PathRow{}
}

func TestFoldsRequestsAndStatus(t *testing.T) {
	a := newAgg(50)
	en := &Enriched{}
	for _, status := range []uint16{200, 200, 404} {
		ev := baseEvent()
		ev.Status = status
		a.Record(ev, en)
	}
	r := a.TakeRollup(60_000)
	if len(r.Stats) != 1 {
		t.Fatalf("stats = %d", len(r.Stats))
	}
	row := r.Stats[0]
	if row.Requests != 3 || row.S2xx != 2 || row.S4xx != 1 || row.App != "app-1" || row.Host != "example.com" {
		t.Fatalf("row = %+v", row)
	}
}

func TestBucketFloorsToMinute(t *testing.T) {
	if got := BucketOf(90_000); got != 60_000 {
		t.Fatalf("got %d", got)
	}
}

func TestBreakdownCapsTopnIntoOther(t *testing.T) {
	a := newAgg(2)
	for country, n := range map[string]int{"AA": 3, "BB": 2, "CC": 1} {
		for range n {
			a.Record(baseEvent(), &Enriched{Country: sp(country)})
		}
	}
	rows := rowsOf(a.TakeRollup(60_000), "country")
	if len(rows) != 3 {
		t.Fatalf("2 kept + 1 __other__ row, got %+v", rows)
	}
	if o := findRow(t, rows, "__other__"); o.Requests != 1 {
		t.Fatalf("the single CC request folded into other, got %d", o.Requests)
	}
	if findRow(t, rows, "AA").Requests != 3 || findRow(t, rows, "BB").Requests != 2 {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestPathsGetPerPathLatency(t *testing.T) {
	a := newAgg(50)
	en := &Enriched{}
	fast, slow := baseEvent(), baseEvent()
	fast.Path, fast.DurationMs = "/fast", 5
	slow.Path, slow.DurationMs = "/slow", 500
	for range 5 {
		a.Record(fast, en)
	}
	for range 5 {
		a.Record(slow, en)
	}
	r := a.TakeRollup(60_000)
	if len(r.Paths) != 2 {
		t.Fatalf("paths = %d", len(r.Paths))
	}
	f, s := findPath(t, r.Paths, "/fast"), findPath(t, r.Paths, "/slow")
	fd, _ := sketches.DecodeLatency(f.LatencyTDigest)
	sd, _ := sketches.DecodeLatency(s.LatencyTDigest)
	if fd.Quantile(0.5) >= sd.Quantile(0.5) {
		t.Fatal("per-path digest must reflect that path's own latencies")
	}
	if f.Requests != 5 || s.Requests != 5 {
		t.Fatalf("requests %d %d", f.Requests, s.Requests)
	}
}

func TestPathsCountClientAndServerErrors(t *testing.T) {
	a := newAgg(50)
	for _, status := range []uint16{200, 404, 422, 500} {
		ev := baseEvent()
		ev.Path, ev.Status = "/checkout", status
		a.Record(ev, &Enriched{})
	}
	p := findPath(t, a.TakeRollup(60_000).Paths, "/checkout")
	if p.Requests != 4 || p.S4xx != 2 || p.S5xx != 1 {
		t.Fatalf("path = %+v", p)
	}
}

func TestPathErrorsFollowEvictedRequestsIntoOther(t *testing.T) {
	a := newAgg(1)
	for range 2 {
		ev := baseEvent()
		ev.Path = "/popular"
		a.Record(ev, &Enriched{})
	}
	failed := baseEvent()
	failed.Path, failed.Status = "/failed", 500
	a.Record(failed, &Enriched{})

	o := findPath(t, a.TakeRollup(60_000).Paths, "__other__")
	if o.Requests != 1 || o.S4xx != 0 || o.S5xx != 1 {
		t.Fatalf("other = %+v", o)
	}
}

func TestUniquesSkipWhenClientIpAbsent(t *testing.T) {
	a := newAgg(50)
	a.Record(baseEvent(), &Enriched{})
	a.Record(baseEvent(), &Enriched{ClientIP: ip("1.2.3.4")})
	r := a.TakeRollup(60_000)
	if len(r.Stats) != 1 {
		t.Fatalf("stats = %d", len(r.Stats))
	}
	u, err := sketches.DecodeUniques(r.Stats[0].UniquesHLL)
	if err != nil || u.Count() != 1 {
		t.Fatalf("err=%v", err)
	}
}

func TestTakeRollupClearsStateForNextWindow(t *testing.T) {
	a := newAgg(50)
	a.Record(baseEvent(), &Enriched{})
	first := a.TakeRollup(60_000)
	if first.Stats[0].Requests != 1 || len(first.Paths) != 1 || len(first.Breakdown) == 0 {
		t.Fatalf("first = %+v", first)
	}
	second := a.TakeRollup(120_000)
	if len(second.Stats)+len(second.Paths)+len(second.Breakdown) != 0 {
		t.Fatalf("second = %+v", second)
	}
	a.Record(baseEvent(), &Enriched{})
	third := a.TakeRollup(180_000)
	if len(third.Stats) != 1 || third.Stats[0].Requests != 1 {
		t.Fatalf("third = %+v", third)
	}
}

func TestAgentDimensionRecordsAKnownAiAgent(t *testing.T) {
	a := newAgg(50)
	a.Record(baseEvent(), &Enriched{AgentName: "GPTBot", Bot: true})
	rows := rowsOf(a.TakeRollup(60_000), "agent")
	if len(rows) != 1 || rows[0].Value != "GPTBot" || rows[0].Requests != 1 {
		t.Fatalf("one agent row for the bot request, got %+v", rows)
	}
}

func TestAgentDimensionIsAbsentForNormalBrowserTraffic(t *testing.T) {
	a := newAgg(50)
	a.Record(baseEvent(), &Enriched{})
	if rows := rowsOf(a.TakeRollup(60_000), "agent"); len(rows) != 0 {
		t.Fatalf("non-bot traffic must not produce an agent row: %+v", rows)
	}
}

// The agent value prefers Cloudflare's verified-bot name, then the
// known-agent name, then woothee's crawler name.
func TestAgentDimensionPrecedence(t *testing.T) {
	cases := []struct {
		cfBot *string
		en    Enriched
		want  string
	}{
		{sp("Googlebot-CF"), Enriched{AgentName: "GPTBot", UA: UaInfo{Browser: "Googlebot", IsBot: true}}, "Googlebot-CF"},
		{sp(""), Enriched{AgentName: "GPTBot"}, "GPTBot"},
		{nil, Enriched{UA: UaInfo{Browser: "Googlebot", IsBot: true}}, "Googlebot"},
		{nil, Enriched{UA: UaInfo{Browser: "Chrome"}}, ""},
	}
	for _, c := range cases {
		a := newAgg(50)
		ev := baseEvent()
		ev.CFVerifiedBot = c.cfBot
		a.Record(ev, &c.en)
		rows := rowsOf(a.TakeRollup(60_000), "agent")
		got := ""
		if len(rows) == 1 {
			got = rows[0].Value
		}
		if got != c.want {
			t.Fatalf("got %q, want %q", got, c.want)
		}
	}
}

func TestIpDimensionRecordsTheResolvedClientIp(t *testing.T) {
	a := newAgg(50)
	a.Record(baseEvent(), &Enriched{ClientIP: ip("203.0.113.7")})
	rows := rowsOf(a.TakeRollup(60_000), "ip")
	if len(rows) != 1 || rows[0].Value != "203.0.113.7" || rows[0].Requests != 1 {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestIpDimensionIsAbsentWhenClientIpUnresolved(t *testing.T) {
	a := newAgg(50)
	a.Record(baseEvent(), &Enriched{})
	if rows := rowsOf(a.TakeRollup(60_000), "ip"); len(rows) != 0 {
		t.Fatalf("rows = %+v", rows)
	}
}

func ipValues(mode config.IPMode, ips ...string) []string {
	a := NewAggregator(50, mode)
	for _, s := range ips {
		a.Record(baseEvent(), &Enriched{ClientIP: ip(s)})
	}
	var values []string
	for _, r := range rowsOf(a.TakeRollup(60_000), "ip") {
		values = append(values, r.Value)
	}
	slices.Sort(values)
	return values
}

func TestAnonymizedIpModeRecordsOnlyTheNetwork(t *testing.T) {
	got := ipValues(config.IPModeAnonymized, "203.0.113.7", "203.0.113.99", "::ffff:198.51.100.4", "2001:db8:1:2::5")
	want := []string{"198.51.100.0/24", "2001:db8:1::/48", "203.0.113.0/24"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestOffIpModeRecordsNoIpRowsButKeepsUniques(t *testing.T) {
	if got := ipValues(config.IPModeOff, "203.0.113.7"); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	a := NewAggregator(50, config.IPModeOff)
	for _, s := range []string{"203.0.113.7", "203.0.113.8"} {
		a.Record(baseEvent(), &Enriched{ClientIP: ip(s)})
	}
	u, err := sketches.DecodeUniques(a.TakeRollup(60_000).Stats[0].UniquesHLL)
	if err != nil || u.Count() != 2 {
		t.Fatalf("unique visitors still count every IP; err=%v", err)
	}
}

func TestIpValueAllowedMatchesEachMode(t *testing.T) {
	for _, v := range []string{"203.0.113.7", "203.0.113.0/24", "__other__"} {
		if !IPValueAllowed(config.IPModeFull, v) || IPValueAllowed(config.IPModeOff, v) {
			t.Fatalf("%q", v)
		}
	}
	for _, v := range []string{"203.0.113.0/24", "2001:db8:1::/48", "__other__"} {
		if !IPValueAllowed(config.IPModeAnonymized, v) {
			t.Fatalf("%q must be allowed", v)
		}
	}
	for _, v := range []string{
		"203.0.113.7", "203.0.113.0", "203.0.113.7/24", "203.0.113.0/16",
		"2001:db8:1:2::5", "2001:db8:1::/64", "::ffff:203.0.113.0/24", "not-an-ip",
	} {
		if IPValueAllowed(config.IPModeAnonymized, v) {
			t.Fatalf("%q must be rejected", v)
		}
	}
}

func TestUseragentDimensionRecordsTheRawUserAgent(t *testing.T) {
	a := newAgg(50)
	ev := baseEvent()
	ua := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
	ev.UserAgent = &ua
	a.Record(ev, &Enriched{})
	rows := rowsOf(a.TakeRollup(60_000), "useragent")
	if len(rows) != 1 || rows[0].Value != ua || rows[0].Requests != 1 {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestUseragentDimensionIsAbsentWhenHeaderMissing(t *testing.T) {
	a := newAgg(50)
	a.Record(baseEvent(), &Enriched{})
	if rows := rowsOf(a.TakeRollup(60_000), "useragent"); len(rows) != 0 {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestAlwaysRecordedDimensionsBypassEmptySkip(t *testing.T) {
	a := newAgg(50)
	ev := baseEvent()
	ev.Method = ""
	a.Record(ev, &Enriched{})
	rows := rowsOf(a.TakeRollup(60_000), "method")
	if len(rows) != 1 || rows[0].Value != "" || rows[0].Requests != 1 {
		t.Fatalf("method dimension must always produce a row: %+v", rows)
	}
}

func cityEn(key string, coords *store.LatLon) *Enriched {
	return &Enriched{City: &CityHit{Key: key, Coords: coords}}
}

type valueCount struct {
	value    string
	requests int64
}

func cityRows(r WindowRollup) []valueCount {
	var out []valueCount
	for _, b := range rowsOf(r, "city") {
		out = append(out, valueCount{b.Value, b.Requests})
	}
	slices.SortFunc(out, func(x, y valueCount) int { return strings.Compare(x.value, y.value) })
	return out
}

func TestCityDimensionCountsTheKeyAndKeepsTheFirstCoordinates(t *testing.T) {
	a := newAgg(50)
	a.Record(baseEvent(), cityEn("DE|BE|Berlin", &store.LatLon{Lat: 52.52, Lon: 13.405}))
	a.Record(baseEvent(), cityEn("DE|BE|Berlin", &store.LatLon{Lat: 1, Lon: 2}))
	r := a.TakeRollup(60_000)
	if got := cityRows(r); !slices.Equal(got, []valueCount{{"DE|BE|Berlin", 2}}) {
		t.Fatalf("rows = %+v", got)
	}
	if !slices.Equal(r.CityCoords, []store.CityCoordRow{{Value: "DE|BE|Berlin", Lat: 52.52, Lon: 13.405}}) {
		t.Fatalf("coords = %+v", r.CityCoords)
	}
}

func TestACityWithNoCoordinatesHasARowButNoCoordinateRow(t *testing.T) {
	a := newAgg(50)
	a.Record(baseEvent(), cityEn("SG||Singapore", nil))
	r := a.TakeRollup(60_000)
	if got := cityRows(r); !slices.Equal(got, []valueCount{{"SG||Singapore", 1}}) || len(r.CityCoords) != 0 {
		t.Fatalf("rows = %+v coords = %+v", got, r.CityCoords)
	}
}

func TestNoCityGivesNoCityRow(t *testing.T) {
	a := newAgg(50)
	a.Record(baseEvent(), &Enriched{})
	r := a.TakeRollup(60_000)
	if len(cityRows(r)) != 0 || len(r.CityCoords) != 0 {
		t.Fatalf("rollup = %+v", r)
	}
}

func TestCoordinatesAreKeptOnlyForCitiesInsideTheTopN(t *testing.T) {
	a := newAgg(1)
	for range 3 {
		a.Record(baseEvent(), cityEn("DE|BE|Berlin", &store.LatLon{Lat: 52.52, Lon: 13.405}))
	}
	a.Record(baseEvent(), cityEn("FR|IDF|Paris", &store.LatLon{Lat: 48.85, Lon: 2.35}))
	r := a.TakeRollup(60_000)
	if got := cityRows(r); !slices.Equal(got, []valueCount{{"DE|BE|Berlin", 3}, {"__other__", 1}}) {
		t.Fatalf("rows = %+v", got)
	}
	if len(r.CityCoords) != 1 || r.CityCoords[0].Value != "DE|BE|Berlin" {
		t.Fatalf("coords = %+v", r.CityCoords)
	}
}

func TestALongCityKeyUsesTheSameTruncatedValueForCoordinates(t *testing.T) {
	long := "DE|BE|" + strings.Repeat("x", 2000)
	a := newAgg(50)
	a.Record(baseEvent(), cityEn(long, &store.LatLon{Lat: 52.52, Lon: 13.405}))
	r := a.TakeRollup(60_000)
	rows := cityRows(r)
	if len(rows) != 1 || len(rows[0].value) >= len(long) || r.CityCoords[0].Value != rows[0].value {
		t.Fatalf("rows = %d coords = %+v", len(rows), len(r.CityCoords))
	}
}

func TestTakeRollupClearsTheCityCoordinates(t *testing.T) {
	a := newAgg(50)
	a.Record(baseEvent(), cityEn("DE|BE|Berlin", &store.LatLon{Lat: 52.52, Lon: 13.405}))
	a.TakeRollup(60_000)
	if c := a.TakeRollup(120_000).CityCoords; len(c) != 0 {
		t.Fatalf("coords = %+v", c)
	}
}

func TestCityCoordinatesStayBoundedWithinAWindow(t *testing.T) {
	a := newAgg(1)
	for i := range 500 {
		a.Record(baseEvent(), cityEn(fmt.Sprintf("DE|BE|City%d", i), &store.LatLon{Lat: 52, Lon: 13}))
	}
	if n := len(a.cityCoords); n > sketches.SoftCapTrigger {
		t.Fatalf("%d coordinate entries kept", n)
	}
}

func TestOffIpModeRecordsNoCity(t *testing.T) {
	berlinHit := cityEn("DE|BE|Berlin", &store.LatLon{Lat: 52.52, Lon: 13.405})
	a := NewAggregator(50, config.IPModeOff)
	a.Record(baseEvent(), berlinHit)
	r := a.TakeRollup(60_000)
	if len(cityRows(r)) != 0 || len(r.CityCoords) != 0 {
		t.Fatalf("off mode rollup = %+v", r)
	}
	for _, mode := range []config.IPMode{config.IPModeFull, config.IPModeAnonymized} {
		a := NewAggregator(50, mode)
		a.Record(baseEvent(), berlinHit)
		r := a.TakeRollup(60_000)
		if got := cityRows(r); !slices.Equal(got, []valueCount{{"DE|BE|Berlin", 1}}) || len(r.CityCoords) != 1 {
			t.Fatalf("mode %v: rows = %+v coords = %+v", mode, got, r.CityCoords)
		}
	}
}

func TestCityCoordinatePrunesAreRareInAFloodOverManyApps(t *testing.T) {
	const apps, records = 20, 20_000
	a := newAgg(1)
	prunes := 0
	for i := range records {
		ev := baseEvent()
		ev.App = fmt.Sprintf("app-%d", i%apps)
		before := len(a.cityCoords)
		a.Record(ev, cityEn(fmt.Sprintf("DE|BE|City%d", i), &store.LatLon{Lat: 52, Lon: 13}))
		if len(a.cityCoords) < before {
			prunes++
		}
	}
	limit := sketches.SoftCapTrigger * apps
	if prunes > records/(limit/2) {
		t.Fatalf("%d prunes in %d records", prunes, records)
	}
}

// totalWeight sums the centroid weights of a postcard Vec<(f64, f64)> blob.
func totalWeight(t *testing.T, blob []byte) float64 {
	t.Helper()
	n, k := binary.Uvarint(blob)
	if k <= 0 || len(blob) != k+int(n)*16 {
		t.Fatalf("not a centroid blob: %x", blob)
	}
	sum := 0.0
	for i := range int(n) {
		sum += math.Float64frombits(binary.LittleEndian.Uint64(blob[k+i*16+8:]))
	}
	return sum
}

func TestRollupDigestsKeepEveryLatency(t *testing.T) {
	a := newAgg(50)
	ev := baseEvent()
	ev.Path = "/p"
	for i := range 1001 {
		ev.DurationMs = float64(i)
		a.Record(ev, &Enriched{})
	}
	r := a.TakeRollup(60_000)
	for _, blob := range [][]byte{r.Stats[0].LatencyTDigest, findPath(t, r.Paths, "/p").LatencyTDigest} {
		if w := totalWeight(t, blob); w != 1001 {
			t.Fatalf("weight = %v", w)
		}
		d, err := sketches.DecodeLatency(blob)
		if err != nil || d.Quantile(0) != 0 || d.Quantile(1) != 1000 || math.Abs(d.Quantile(0.5)-500) >= 10 {
			t.Fatalf("err=%v q0=%v q1=%v q.5=%v", err, d.Quantile(0), d.Quantile(1), d.Quantile(0.5))
		}
	}
}
