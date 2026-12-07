package api

import (
	"cmp"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"

	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic/sketches"
)

// Traffic analytics queries. Rows of the three tiers are merged here,
// sketches included, rather than in SQL.

const (
	minuteMs int64 = 60_000
	hourMs   int64 = 3_600_000
	dayMs    int64 = 86_400_000

	defaultLimit     = 50
	maxLimit         = 1_000
	defaultAppsLimit = 200
	// maxScanRows is the SQL LIMIT of the bounded reads: a memory backstop
	// that real queries stay far below. Reaching it is logged.
	maxScanRows = 1_000_000
)

var (
	topFields       = []string{"from", "to", "limit"}
	seriesFields    = []string{"range"}
	dashboardFields = []string{"from", "to", "range", "paths_limit", "breakdown_limit", "apps_limit"}
)

// dashboardDimensions are the breakdowns of the dashboard, in wire order.
var dashboardDimensions = []string{
	"country", "city", "referer", "browser", "os", "device",
	"protocol", "cache", "status", "agent", "ip", "useragent",
}

type scope int

const (
	scopeServer scope = iota
	scopeApp
	scopeResource
)

// target is the set of app keys a query reads: every key, one key, or a
// resource (the key `uuid` and every key starting with `uuid-`).
type target struct {
	scope scope
	key   string
}

func (t target) label() string {
	switch t.scope {
	case scopeApp:
		return t.key
	case scopeResource:
		return t.key + "-*"
	}
	return "*"
}

func (t target) filter() *store.AppFilter {
	var f store.AppFilter
	switch t.scope {
	case scopeApp:
		f = store.ExactApp(t.key)
	case scopeResource:
		f = store.ResourceApp(t.key)
	default:
		return nil
	}
	return &f
}

func (t target) stats(a *store.AnalyticsStore, tier store.Tier, lo, hi int64) ([]store.StatsRow, error) {
	if f := t.filter(); f != nil {
		return a.StatsFor(tier, *f, lo, hi)
	}
	return a.StatsRowsBetween(tier, lo, hi)
}

// paths reads the path rows of one tier. Only a filtered read is bounded.
func (t target) paths(a *store.AnalyticsStore, tier store.Tier, lo, hi int64) ([]store.PathRow, error) {
	f := t.filter()
	if f == nil {
		return a.PathsRowsBetween(tier, lo, hi)
	}
	rows, err := a.PathsFor(tier, *f, lo, hi, maxScanRows)
	warnIfTruncated("paths", t.label(), len(rows))
	return rows, err
}

func (t target) breakdown(a *store.AnalyticsStore, tier store.Tier, dim string, lo, hi int64) ([]store.BreakdownRow, error) {
	var rows []store.BreakdownRow
	var err error
	if f := t.filter(); f != nil {
		rows, err = a.BreakdownFor(tier, *f, dim, lo, hi, maxScanRows)
	} else {
		rows, err = a.BreakdownDimRowsBetween(tier, dim, lo, hi, maxScanRows)
	}
	warnIfTruncated("breakdown", t.label(), len(rows))
	return rows, err
}

// warnIfTruncated logs a read that came back at its row budget: the SQL
// LIMIT may have cut rows out of the grouping.
func warnIfTruncated(query, app string, rows int) {
	if rows >= maxScanRows {
		slog.Warn("traffic scan hit its row budget; results may be truncated",
			"query", query, "app", app, "rows", rows, "budget", maxScanRows)
	}
}

// trafficRoute decodes the path parameters of a traffic route: the target
// key first (app and resource scopes), then the rest.
func trafficRoute(r *request, sc scope) (target, []string, *response) {
	params, resp := r.pathParams()
	if resp != nil {
		return target{}, nil, resp
	}
	if sc == scopeServer {
		return target{scope: sc}, params, nil
	}
	return target{scope: sc, key: params[0]}, params[1:], nil
}

func analyticsDisabled() response {
	return jsonResponse(http.StatusNotFound, errorBody{Error: "traffic analytics not enabled"})
}

func floorTo(ts, width int64) int64 {
	q := ts / width
	if ts%width != 0 && ts < 0 {
		q--
	}
	return q * width
}

type tierRead struct {
	tier   store.Tier
	lo, hi int64
}

// tierReads are the reads that cover [from, to]: each tier from the start
// of its own bucket that holds `from`. Compaction moves a window between
// tiers in one transaction, so a timestamp lives in exactly one tier and the
// union never counts twice.
func tierReads(from, to int64) []tierRead {
	return []tierRead{
		{store.TierM1, floorTo(from, minuteMs), to},
		{store.TierH1, floorTo(from, hourMs), to},
		{store.TierD1, floorTo(from, dayMs), to},
	}
}

// tierReadsFor reads only tiers at or finer than the series width, so no
// source bucket spans two output buckets. Hourly output skips the day tier,
// which compaction fills only a day after the hours.
func tierReadsFor(width, from, to int64) []tierRead {
	all := tierReads(from, to)
	if width == hourMs {
		return all[:2]
	}
	return all
}

// resolveSeries maps `range` to a bucket width and count.
func resolveSeries(raw string) (int64, int, *response) {
	switch raw {
	case "", "24h":
		return hourMs, 24, nil
	case "7d":
		return dayMs, 7, nil
	case "30d":
		return dayMs, 30, nil
	}
	resp := badRequest("Invalid 'range'. Use one of: 24h, 7d, 30d")
	return 0, 0, &resp
}

// resolveLimit parses a top-N cap like Rust's usize::from_str: an optional
// '+', then digits. 0 and garbage are rejected, and the cap is clamped.
func resolveLimit(raw string, fallback int) (int, *response) {
	if raw == "" {
		return fallback, nil
	}
	digits := raw
	if digits[0] == '+' {
		digits = digits[1:]
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || n == 0 {
		resp := badRequest("Invalid 'limit'. Use a positive integer up to " + strconv.Itoa(maxLimit))
		return 0, &resp
	}
	return int(min(n, maxLimit)), nil
}

func satAdd(a, b int64) int64 {
	s := a + b
	if (s > a) == (b > 0) {
		return s
	}
	if b > 0 {
		return math.MaxInt64
	}
	return math.MinInt64
}

func decodeLatency(b []byte, attrs ...any) *sketches.LatencyDigest {
	d, err := sketches.DecodeLatency(b)
	if err != nil {
		slog.Warn("skipping undecodable latency sketch", append([]any{"error", err.Error()}, attrs...)...)
		return nil
	}
	return d
}

func mergeUniques(u *sketches.Uniques, b []byte, attrs ...any) {
	if err := u.MergeBytes(b); err != nil {
		slog.Warn("skipping undecodable uniques sketch", append([]any{"error", err.Error()}, attrs...)...)
	}
}

func rowAttrs(r store.StatsRow) []any {
	return []any{"app", r.App, "host", r.Host, "bucket", r.Bucket}
}

func summarizeStats(rows []store.StatsRow) trafficOverview {
	var out trafficOverview
	digests := make([]*sketches.LatencyDigest, 0, len(rows))
	visitors := sketches.NewUniques()
	for _, r := range rows {
		out.Requests = satAdd(out.Requests, r.Requests)
		out.BytesIn = satAdd(out.BytesIn, r.BytesIn)
		out.BytesOut = satAdd(out.BytesOut, r.BytesOut)
		out.Status.S2xx = satAdd(out.Status.S2xx, r.S2xx)
		out.Status.S3xx = satAdd(out.Status.S3xx, r.S3xx)
		out.Status.S4xx = satAdd(out.Status.S4xx, r.S4xx)
		out.Status.S5xx = satAdd(out.Status.S5xx, r.S5xx)
		if d := decodeLatency(r.LatencyTDigest, rowAttrs(r)...); d != nil {
			digests = append(digests, d)
		}
		mergeUniques(visitors, r.UniquesHLL, rowAttrs(r)...)
	}
	latency := sketches.MergeLatency(digests)
	out.Latency = trafficLatency{
		P50: f64(latency.Quantile(0.5)),
		P95: f64(latency.Quantile(0.95)),
		P99: f64(latency.Quantile(0.99)),
	}
	out.UniqueVisitors = visitors.Count()
	return out
}

// aggregateSeries re-buckets stats rows into count zero-filled buckets of
// width ms, ending at the bucket that holds now. Counters sum; visitors and
// p95 are sketch merges within each output bucket.
func aggregateSeries(rows []store.StatsRow, now, width int64, count int) []trafficSeriesBucket {
	first := floorTo(now, width) - int64(count-1)*width
	out := make([]trafficSeriesBucket, count)
	visitors := make([]*sketches.Uniques, count)
	digests := make([][]*sketches.LatencyDigest, count)
	for i := range out {
		out[i].Bucket = first + int64(i)*width
		visitors[i] = sketches.NewUniques()
	}
	for _, r := range rows {
		idx := (floorTo(r.Bucket, width) - first) / width
		if idx < 0 || idx >= int64(count) {
			continue
		}
		slot := &out[idx]
		slot.Requests = satAdd(slot.Requests, r.Requests)
		slot.BytesIn = satAdd(slot.BytesIn, r.BytesIn)
		slot.BytesOut = satAdd(slot.BytesOut, r.BytesOut)
		slot.S2xx = satAdd(slot.S2xx, r.S2xx)
		slot.S3xx = satAdd(slot.S3xx, r.S3xx)
		slot.S4xx = satAdd(slot.S4xx, r.S4xx)
		slot.S5xx = satAdd(slot.S5xx, r.S5xx)
		mergeUniques(visitors[idx], r.UniquesHLL, rowAttrs(r)...)
		if d := decodeLatency(r.LatencyTDigest, rowAttrs(r)...); d != nil {
			digests[idx] = append(digests[idx], d)
		}
	}
	for i := range out {
		out[i].UniqueVisitors = visitors[i].Count()
		out[i].P95 = f64(sketches.MergeLatency(digests[i]).Quantile(0.95))
	}
	return out
}

// topPaths groups by (app, path), so one path served by two apps stays two
// rows, and ranks by requests, then app and path.
func topPaths(rows []store.PathRow, limit int) []trafficPath {
	type key struct{ app, path string }
	type acc struct {
		requests, bytesOut, s4xx, s5xx int64
		latency                        *sketches.LatencyDigest
	}
	byPath := map[key]*acc{}
	for _, r := range rows {
		k := key{r.App, r.Path}
		a := byPath[k]
		if a == nil {
			a = &acc{latency: &sketches.LatencyDigest{}}
			byPath[k] = a
		}
		a.requests = satAdd(a.requests, r.Requests)
		a.bytesOut = satAdd(a.bytesOut, r.BytesOut)
		a.s4xx = satAdd(a.s4xx, r.S4xx)
		a.s5xx = satAdd(a.s5xx, r.S5xx)
		d, err := sketches.DecodeLatency(r.LatencyTDigest)
		if err != nil {
			slog.Warn("skipping undecodable path latency sketch", "error", err.Error(), "app", r.App, "bucket", r.Bucket)
			continue
		}
		a.latency = sketches.MergeLatency([]*sketches.LatencyDigest{a.latency, d})
	}
	out := make([]trafficPath, 0, len(byPath))
	for k, a := range byPath {
		out = append(out, trafficPath{
			Path: k.path, App: k.app, Requests: a.requests, BytesOut: a.bytesOut,
			S4xx: a.s4xx, S5xx: a.s5xx,
			P50: f64(a.latency.Quantile(0.5)), P95: f64(a.latency.Quantile(0.95)),
		})
	}
	slices.SortFunc(out, func(x, y trafficPath) int {
		return cmp.Or(cmp.Compare(y.Requests, x.Requests), cmp.Compare(x.App, y.App), cmp.Compare(x.Path, y.Path))
	})
	return out[:min(limit, len(out))]
}

func topBreakdown(rows []store.BreakdownTotal, limit int) []trafficBreakdownEntry {
	type acc struct{ requests, bytesOut int64 }
	byValue := map[string]*acc{}
	for _, r := range rows {
		a := byValue[r.Value]
		if a == nil {
			a = &acc{}
			byValue[r.Value] = a
		}
		a.requests = satAdd(a.requests, r.Requests)
		a.bytesOut = satAdd(a.bytesOut, r.BytesOut)
	}
	out := make([]trafficBreakdownEntry, 0, len(byValue))
	for v, a := range byValue {
		out = append(out, trafficBreakdownEntry{Value: v, Requests: a.requests, BytesOut: a.bytesOut})
	}
	slices.SortFunc(out, func(x, y trafficBreakdownEntry) int {
		return cmp.Or(cmp.Compare(y.Requests, x.Requests), cmp.Compare(x.Value, y.Value))
	})
	return out[:min(limit, len(out))]
}

// rankedBreakdown ranks a dimension and adds coordinates to the city values
// that have them.
func rankedBreakdown(a *store.AnalyticsStore, dim string, rows []store.BreakdownTotal, limit int) ([]trafficBreakdownEntry, error) {
	entries := topBreakdown(rows, limit)
	if dim != "city" {
		return entries, nil
	}
	values := make([]string, len(entries))
	for i, e := range entries {
		values[i] = e.Value
	}
	coords, err := a.CityCoords(values)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		if c, found := coords[entries[i].Value]; found {
			lat, lon := f64(c.Lat), f64(c.Lon)
			entries[i].Lat, entries[i].Lon = &lat, &lon
		}
	}
	return entries, nil
}

func breakdownTotals(rows []store.BreakdownRow) []store.BreakdownTotal {
	return mapRows(rows, func(r store.BreakdownRow) store.BreakdownTotal {
		return store.BreakdownTotal{Value: r.Value, Requests: r.Requests, BytesOut: r.BytesOut}
	})
}

// appLeaderboard groups the server-wide stats rows by app and ranks the
// overviews by requests, then uuid.
func appLeaderboard(rows []store.StatsRow, limit int) []trafficAppEntry {
	byApp := map[string][]store.StatsRow{}
	for _, r := range rows {
		byApp[r.App] = append(byApp[r.App], r)
	}
	out := make([]trafficAppEntry, 0, len(byApp))
	for app, appRows := range byApp {
		out = append(out, trafficAppEntry{UUID: app, Overview: summarizeStats(appRows)})
	}
	slices.SortFunc(out, func(x, y trafficAppEntry) int {
		return cmp.Or(cmp.Compare(y.Overview.Requests, x.Overview.Requests), cmp.Compare(x.UUID, y.UUID))
	})
	return out[:min(limit, len(out))]
}

// analyticsRead runs read on an analytics slot.
func (s *server) analyticsRead(r *request, read func(a *store.AnalyticsStore) (any, error)) response {
	return s.withSlot(r, s.analyticsSlots, func() response {
		out, err := read(s.Analytics)
		if err != nil {
			return internalError(err)
		}
		return ok(out)
	})
}

func (s *server) trafficApps(r *request) response {
	if s.Analytics == nil {
		return analyticsDisabled()
	}
	return s.analyticsRead(r, func(a *store.AnalyticsStore) (any, error) {
		apps, err := a.Apps()
		return nonNil(apps), err
	})
}

func (s *server) attribution(*request) response {
	if s.Analytics == nil {
		return analyticsDisabled()
	}
	return ok(trafficAttribution{Attribution: s.GeoIPAttribution.Get()})
}

func (s *server) overview(sc scope) func(*request) response {
	return func(r *request) response {
		t, _, resp := trafficRoute(r, sc)
		if resp != nil {
			return *resp
		}
		q, resp := parseQuery(r.http, rangeFields...)
		if resp != nil {
			return *resp
		}
		if s.Analytics == nil {
			return analyticsDisabled()
		}
		from, to, resp := resolveRange(q, hostDefaultFrom)
		if resp != nil {
			return *resp
		}
		return s.analyticsRead(r, func(a *store.AnalyticsStore) (any, error) {
			rows, err := readTiers(tierReads(from, to), func(tr tierRead) ([]store.StatsRow, error) {
				return t.stats(a, tr.tier, tr.lo, tr.hi)
			})
			return summarizeStats(rows), err
		})
	}
}

func (s *server) paths(sc scope) func(*request) response {
	return func(r *request) response {
		t, _, resp := trafficRoute(r, sc)
		if resp != nil {
			return *resp
		}
		q, resp := parseQuery(r.http, topFields...)
		if resp != nil {
			return *resp
		}
		if s.Analytics == nil {
			return analyticsDisabled()
		}
		from, to, resp := resolveRange(q, hostDefaultFrom)
		if resp != nil {
			return *resp
		}
		limit, resp := resolveLimit(q["limit"], defaultLimit)
		if resp != nil {
			return *resp
		}
		return s.analyticsRead(r, func(a *store.AnalyticsStore) (any, error) {
			rows, err := readTiers(tierReads(from, to), func(tr tierRead) ([]store.PathRow, error) {
				return t.paths(a, tr.tier, tr.lo, tr.hi)
			})
			return topPaths(rows, limit), err
		})
	}
}

func (s *server) breakdown(sc scope) func(*request) response {
	return func(r *request) response {
		t, rest, resp := trafficRoute(r, sc)
		if resp != nil {
			return *resp
		}
		dim := rest[0]
		q, resp := parseQuery(r.http, topFields...)
		if resp != nil {
			return *resp
		}
		if s.Analytics == nil {
			return analyticsDisabled()
		}
		from, to, resp := resolveRange(q, hostDefaultFrom)
		if resp != nil {
			return *resp
		}
		limit, resp := resolveLimit(q["limit"], defaultLimit)
		if resp != nil {
			return *resp
		}
		return s.analyticsRead(r, func(a *store.AnalyticsStore) (any, error) {
			rows, err := readTiers(tierReads(from, to), func(tr tierRead) ([]store.BreakdownTotal, error) {
				rows, err := t.breakdown(a, tr.tier, dim, tr.lo, tr.hi)
				return breakdownTotals(rows), err
			})
			if err != nil {
				return nil, err
			}
			return rankedBreakdown(a, dim, rows, limit)
		})
	}
}

func (s *server) series(sc scope) func(*request) response {
	return func(r *request) response {
		t, _, resp := trafficRoute(r, sc)
		if resp != nil {
			return *resp
		}
		q, resp := parseQuery(r.http, seriesFields...)
		if resp != nil {
			return *resp
		}
		if s.Analytics == nil {
			return analyticsDisabled()
		}
		width, count, resp := resolveSeries(q["range"])
		if resp != nil {
			return *resp
		}
		now := nowMs()
		from := floorTo(now, width) - int64(count-1)*width
		return s.analyticsRead(r, func(a *store.AnalyticsStore) (any, error) {
			rows, err := readTiers(tierReadsFor(width, from, now), func(tr tierRead) ([]store.StatsRow, error) {
				return t.stats(a, tr.tier, tr.lo, tr.hi)
			})
			return aggregateSeries(rows, now, width, count), err
		})
	}
}

func readTiers[T any](reads []tierRead, read func(tierRead) ([]T, error)) ([]T, error) {
	var out []T
	for _, tr := range reads {
		rows, err := read(tr)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

type dashboardParams struct {
	from, to, now              int64
	pathsLimit, breakdownLimit int
	seriesWidth                int64
	seriesCount, appsLimit     int
}

func (s *server) dashboard(sc scope) func(*request) response {
	return func(r *request) response {
		t, _, resp := trafficRoute(r, sc)
		if resp != nil {
			return *resp
		}
		q, resp := parseQuery(r.http, dashboardFields...)
		if resp != nil {
			return *resp
		}
		if s.Analytics == nil {
			return analyticsDisabled()
		}
		var p dashboardParams
		if p.from, p.to, resp = resolveRange(q, hostDefaultFrom); resp != nil {
			return *resp
		}
		if p.pathsLimit, resp = resolveLimit(q["paths_limit"], defaultLimit); resp != nil {
			return *resp
		}
		if p.breakdownLimit, resp = resolveLimit(q["breakdown_limit"], defaultLimit); resp != nil {
			return *resp
		}
		// Only the server-wide dashboard has the leaderboard; the others
		// ignore apps_limit, even an invalid one.
		p.appsLimit = defaultAppsLimit
		if sc == scopeServer {
			if p.appsLimit, resp = resolveLimit(q["apps_limit"], defaultAppsLimit); resp != nil {
				return *resp
			}
		}
		if p.seriesWidth, p.seriesCount, resp = resolveSeries(q["range"]); resp != nil {
			return *resp
		}
		attribution := s.GeoIPAttribution.Get()
		p.now = nowMs()
		return s.analyticsRead(r, func(a *store.AnalyticsStore) (any, error) {
			dash, err := buildDashboard(a, t, p)
			if err != nil {
				return nil, err
			}
			dash.Attribution = attribution
			return dash, nil
		})
	}
}

// buildDashboard bundles every traffic shape, each computed exactly as its
// standalone endpoint does.
func buildDashboard(a *store.AnalyticsStore, t target, p dashboardParams) (trafficDashboard, error) {
	var dash trafficDashboard
	reads := tierReads(p.from, p.to)
	statsRows, err := readTiers(reads, func(tr tierRead) ([]store.StatsRow, error) {
		return t.stats(a, tr.tier, tr.lo, tr.hi)
	})
	if err != nil {
		return dash, err
	}
	dash.Overview = summarizeStats(statsRows)

	pathRows, err := readTiers(reads, func(tr tierRead) ([]store.PathRow, error) {
		return t.paths(a, tr.tier, tr.lo, tr.hi)
	})
	if err != nil {
		return dash, err
	}
	dash.Paths = topPaths(pathRows, p.pathsLimit)

	// One read of every dimension per tier; the cap is per dimension.
	byDim := map[string][]store.BreakdownTotal{}
	for _, tr := range reads {
		totals, err := a.BreakdownTotals(tr.tier, t.filter(), dashboardDimensions, tr.lo, tr.hi, maxScanRows)
		if err != nil {
			return dash, err
		}
		for name, rows := range totals {
			warnIfTruncated("dashboard_breakdown", t.label(), len(rows))
			byDim[name] = append(byDim[name], rows...)
		}
	}
	b := &dash.Breakdowns
	for i, field := range []*[]trafficBreakdownEntry{
		&b.Country, &b.City, &b.Referer, &b.Browser, &b.OS, &b.Device,
		&b.Protocol, &b.Cache, &b.Status, &b.Agent, &b.IP, &b.Useragent,
	} {
		name := dashboardDimensions[i]
		if *field, err = rankedBreakdown(a, name, byDim[name], p.breakdownLimit); err != nil {
			return dash, err
		}
	}

	// The series window follows now, not from/to.
	seriesFrom := floorTo(p.now, p.seriesWidth) - int64(p.seriesCount-1)*p.seriesWidth
	seriesRows, err := readTiers(tierReadsFor(p.seriesWidth, seriesFrom, p.now), func(tr tierRead) ([]store.StatsRow, error) {
		return t.stats(a, tr.tier, tr.lo, tr.hi)
	})
	if err != nil {
		return dash, err
	}
	dash.Series = aggregateSeries(seriesRows, p.now, p.seriesWidth, p.seriesCount)

	// The server-wide stats rows cover every app, so the leaderboard needs
	// no query of its own.
	if t.scope == scopeServer {
		apps := appLeaderboard(statsRows, p.appsLimit)
		dash.Apps = &apps
	}
	return dash, nil
}

func nonNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}
