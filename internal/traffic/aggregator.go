package traffic

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic/parser"
	"github.com/coollabsio/sentinel/internal/traffic/sketches"
)

// other is the value of the row that carries a capped top-N's tail.
const other = "__other__"

type appHost struct{ app, host string }

type appPath struct{ app, path string }

// statsAcc holds per-(app, host) exact counters and sketches for a window.
type statsAcc struct {
	requests, bytesIn, bytesOut int64
	s2xx, s3xx, s4xx, s5xx      int64
	digest                      sketches.LatencyDigest
	uniques                     *sketches.Uniques
}

type errorCounts struct{ s4xx, s5xx int64 }

// WindowRollup is one minute window's rows, ready for
// store.AnalyticsStore.FlushWindowWithCoords.
type WindowRollup struct {
	Stats      []store.StatsRow
	Paths      []store.PathRow
	Breakdown  []store.BreakdownRow
	CityCoords []store.CityCoordRow
}

// Aggregator accumulates the current one-minute window. It is not
// clock-driven: the caller decides when a window closed and drains it with
// TakeRollup.
type Aggregator struct {
	topn            int
	ipMode          config.IPMode
	perKey          map[appHost]*statsAcc
	paths           map[string]*sketches.TopN
	pathLatency     map[appPath]*sketches.LatencyDigest
	pathErrors      map[appPath]*errorCounts
	pathOtherErrors map[string]*errorCounts
	// breakdown is app -> dimension -> top-N of dimension values.
	breakdown map[string]map[string]*sketches.TopN
	// cityCoords holds the first coordinates seen per city value.
	cityCoords map[string]store.LatLon
	// cityCoordsKept is the size after the last prune; the next prune waits
	// until the map doubled, so prune cost stays linear per request.
	cityCoordsKept int
}

// NewAggregator caps every top-N (paths and each breakdown dimension) at
// topn entries in TakeRollup.
func NewAggregator(topn int, ipMode config.IPMode) *Aggregator {
	a := &Aggregator{topn: topn, ipMode: ipMode}
	a.reset()
	return a
}

func (a *Aggregator) reset() {
	a.perKey = map[appHost]*statsAcc{}
	a.paths = map[string]*sketches.TopN{}
	a.pathLatency = map[appPath]*sketches.LatencyDigest{}
	a.pathErrors = map[appPath]*errorCounts{}
	a.pathOtherErrors = map[string]*errorCounts{}
	a.breakdown = map[string]map[string]*sketches.TopN{}
	a.cityCoords = map[string]store.LatLon{}
	a.cityCoordsKept = 0
}

// BucketOf floors a millisecond timestamp to its minute.
func BucketOf(tsMs int64) int64 {
	return (tsMs / 60_000) * 60_000
}

// Record folds one enriched event into the current window. Absent optional
// fields are skipped rather than guessed.
func (a *Aggregator) Record(ev *parser.RequestEvent, en *Enriched) {
	app := ev.App

	acc := a.perKey[appHost{app, ev.Host}]
	if acc == nil {
		acc = &statsAcc{uniques: sketches.NewUniques()}
		a.perKey[appHost{app, ev.Host}] = acc
	}
	acc.requests++
	acc.bytesIn += int64(ev.BytesIn)
	acc.bytesOut += int64(ev.BytesOut)
	class := parser.ClassifyStatus(ev.Status)
	switch class {
	case parser.S2xx:
		acc.s2xx++
	case parser.S3xx:
		acc.s3xx++
	case parser.S4xx:
		acc.s4xx++
	case parser.S5xx:
		acc.s5xx++
	}
	acc.digest.Add(ev.DurationMs)
	if en.ClientIP.IsValid() {
		acc.uniques.AddIP(en.ClientIP)
	}

	// Truncated with the same helper TopN.Add uses, so TakeRollup finds the
	// digest under the key TopN stored.
	path := sketches.TruncateKey(ev.Path)
	paths := a.paths[app]
	if paths == nil {
		paths = &sketches.TopN{}
		a.paths[app] = paths
	}
	previousLen := len(paths.Counts)
	_, wasPresent := paths.Counts[path]
	paths.AddBounded(path, 1, ev.BytesOut, a.topn)

	errs := a.pathErrors[appPath{app, path}]
	if errs == nil {
		errs = &errorCounts{}
		a.pathErrors[appPath{app, path}] = errs
	}
	switch class {
	case parser.S4xx:
		errs.s4xx++
	case parser.S5xx:
		errs.s5xx++
	}
	grown := previousLen
	if !wasPresent {
		grown++
	}
	if len(paths.Counts) < grown {
		a.foldEvictedPathErrors(app, paths)
	}

	// A path already folded into __other__ loses its digest at drain time,
	// so only top-N candidates keep one; that bounds pathLatency too.
	if _, ok := paths.Counts[path]; ok {
		d := a.pathLatency[appPath{app, path}]
		if d == nil {
			d = &sketches.LatencyDigest{}
			a.pathLatency[appPath{app, path}] = d
		}
		d.Add(ev.DurationMs)
	}

	dims := a.breakdown[app]
	if dims == nil {
		dims = map[string]*sketches.TopN{}
		a.breakdown[app] = dims
	}
	bytes := ev.BytesOut
	rec := func(dim, value string, skipEmpty bool) {
		if skipEmpty && value == "" {
			return
		}
		t := dims[dim]
		if t == nil {
			t = &sketches.TopN{}
			dims[dim] = t
		}
		t.AddBounded(value, 1, bytes, a.topn)
	}
	recPtr := func(dim string, value *string) {
		if value != nil {
			rec(dim, *value, true)
		}
	}

	rec("status", strconv.FormatUint(uint64(ev.Status), 10), false)
	rec("method", ev.Method, false)
	recPtr("country", en.Country)
	// TRAFFIC_IP_MODE=off records no city: a city can identify as much as
	// an IP network.
	if en.City != nil && a.ipMode != config.IPModeOff {
		rec("city", en.City.Key, true)
		if en.City.Coords != nil {
			key := sketches.TruncateKey(en.City.Key)
			if _, ok := a.cityCoords[key]; !ok {
				a.cityCoords[key] = *en.City.Coords
			}
		}
	}
	recPtr("referer", ev.Referer)
	rec("browser", en.UA.Browser, true)
	rec("os", en.UA.OS, true)
	rec("device", en.UA.Device, true)
	rec("protocol", ev.Protocol, false)
	rec("scheme", ev.Scheme, false)
	recPtr("tls", ev.TLSVersion)
	recPtr("cache", en.Cache)
	rec("bot", strconv.FormatBool(en.Bot), false)

	// The bot's name, for bot traffic only: Cloudflare's verified-bot name,
	// else the known-agent detector, else woothee's crawler name.
	agent := ""
	switch {
	case ev.CFVerifiedBot != nil && *ev.CFVerifiedBot != "":
		agent = *ev.CFVerifiedBot
	case en.AgentName != "":
		agent = en.AgentName
	case en.UA.IsBot:
		agent = en.UA.Browser
	}
	rec("agent", agent, true)

	// ClientIP is already the CF/XFF-resolved real client.
	if en.ClientIP.IsValid() {
		if ip, ok := IPDimensionValue(a.ipMode, en.ClientIP); ok {
			rec("ip", ip, true)
		}
	}

	// The raw User-Agent, verbatim.
	userAgent := ""
	if ev.UserAgent != nil {
		userAgent = *ev.UserAgent
	}
	rec("useragent", userAgent, true)

	a.pruneCityCoords()
}

// pruneCityCoords drops coordinates of cities no app still counts, so a
// flood of distinct cities cannot grow the map past the top-N soft cap.
func (a *Aggregator) pruneCityCoords() {
	limit := satMul(satMul(max(a.topn, 1), sketches.SoftCapTrigger), max(len(a.breakdown), 1))
	if len(a.cityCoords) <= max(limit, satMul(a.cityCoordsKept, 2)) {
		return
	}
	counted := map[string]struct{}{}
	for _, dims := range a.breakdown {
		if cities := dims["city"]; cities != nil {
			for k := range cities.Counts {
				counted[k] = struct{}{}
			}
		}
	}
	for k := range a.cityCoords {
		if _, ok := counted[k]; !ok {
			delete(a.cityCoords, k)
		}
	}
	a.cityCoordsKept = len(a.cityCoords)
}

func satMul(a, b int) int {
	if a != 0 && b > int(^uint(0)>>1)/a {
		return int(^uint(0) >> 1)
	}
	return a * b
}

// TakeRollup drains the window into rows for bucket, capping every top-N
// at topn with the overflow in a value "__other__" row, and resets all
// state for the next window. Rows come out sorted by key.
func (a *Aggregator) TakeRollup(bucket int64) WindowRollup {
	var r WindowRollup

	for _, k := range slices.SortedFunc(maps.Keys(a.perKey), cmpAppHost) {
		acc := a.perKey[k]
		r.Stats = append(r.Stats, store.StatsRow{
			Bucket: bucket, App: k.app, Host: k.host,
			Requests: acc.requests, BytesIn: acc.bytesIn, BytesOut: acc.bytesOut,
			S2xx: acc.s2xx, S3xx: acc.s3xx, S4xx: acc.s4xx, S5xx: acc.s5xx,
			LatencyTDigest: acc.digest.ToBytes(),
			UniquesHLL:     acc.uniques.ToBytes(),
		})
	}

	for _, app := range slices.Sorted(maps.Keys(a.paths)) {
		top := a.paths[app]
		top.Cap(a.topn)
		a.foldEvictedPathErrors(app, top)
		for _, path := range slices.Sorted(maps.Keys(top.Counts)) {
			c := top.Counts[path]
			digest := a.pathLatency[appPath{app, path}]
			if digest == nil {
				digest = &sketches.LatencyDigest{}
			}
			var errs errorCounts
			if e := a.pathErrors[appPath{app, path}]; e != nil {
				errs = *e
			}
			r.Paths = append(r.Paths, store.PathRow{
				Bucket: bucket, App: app, Path: path,
				Requests: int64(c.Requests), BytesOut: int64(c.Bytes),
				S4xx: errs.s4xx, S5xx: errs.s5xx,
				LatencyTDigest: digest.ToBytes(),
			})
		}
		if top.Other.Requests > 0 {
			var errs errorCounts
			if e := a.pathOtherErrors[app]; e != nil {
				errs = *e
			}
			r.Paths = append(r.Paths, store.PathRow{
				Bucket: bucket, App: app, Path: other,
				Requests: int64(top.Other.Requests), BytesOut: int64(top.Other.Bytes),
				S4xx: errs.s4xx, S5xx: errs.s5xx,
				LatencyTDigest: (&sketches.LatencyDigest{}).ToBytes(),
			})
		}
	}

	for _, app := range slices.Sorted(maps.Keys(a.breakdown)) {
		dims := a.breakdown[app]
		for _, dim := range slices.Sorted(maps.Keys(dims)) {
			top := dims[dim]
			top.Cap(a.topn)
			values := slices.Sorted(maps.Keys(top.Counts))
			if dim == "city" {
				for _, v := range values {
					if c, ok := a.cityCoords[v]; ok {
						delete(a.cityCoords, v)
						r.CityCoords = append(r.CityCoords, store.CityCoordRow{Value: v, Lat: c.Lat, Lon: c.Lon})
					}
				}
			}
			for _, v := range values {
				c := top.Counts[v]
				r.Breakdown = append(r.Breakdown, store.BreakdownRow{
					Bucket: bucket, App: app, Dimension: dim, Value: v,
					Requests: int64(c.Requests), BytesOut: int64(c.Bytes),
				})
			}
			if top.Other.Requests > 0 {
				r.Breakdown = append(r.Breakdown, store.BreakdownRow{
					Bucket: bucket, App: app, Dimension: dim, Value: other,
					Requests: int64(top.Other.Requests), BytesOut: int64(top.Other.Bytes),
				})
			}
		}
	}

	a.reset()
	return r
}

func cmpAppHost(x, y appHost) int {
	return cmp.Or(strings.Compare(x.app, y.app), strings.Compare(x.host, y.host))
}

// foldEvictedPathErrors moves the error counts of app's paths that are no
// longer in paths into the app's __other__ error counts.
func (a *Aggregator) foldEvictedPathErrors(app string, paths *sketches.TopN) {
	o := a.pathOtherErrors[app]
	if o == nil {
		o = &errorCounts{}
		a.pathOtherErrors[app] = o
	}
	for k, e := range a.pathErrors {
		if k.app != app {
			continue
		}
		if _, ok := paths.Counts[k.path]; ok {
			continue
		}
		o.s4xx += e.s4xx
		o.s5xx += e.s5xx
		delete(a.pathErrors, k)
	}
}

// IPDimensionValue is the `ip` breakdown value for ip under mode; ok=false
// when the mode stores no IPs.
func IPDimensionValue(mode config.IPMode, ip netip.Addr) (string, bool) {
	switch mode {
	case config.IPModeFull:
		return ip.String(), true
	case config.IPModeAnonymized:
		return anonymizeIP(ip), true
	default:
		return "", false
	}
}

// IPValueAllowed reports whether a stored `ip` breakdown value may stay
// under mode. Startup deletes the rows an earlier, less private mode wrote.
func IPValueAllowed(mode config.IPMode, value string) bool {
	switch mode {
	case config.IPModeFull:
		return true
	case config.IPModeAnonymized:
		if value == other {
			return true
		}
		addr, _, ok := strings.Cut(value, "/")
		if !ok {
			return false
		}
		ip, ok := parseIPExact(addr)
		return ok && anonymizeIP(ip) == value
	default:
		return false
	}
}

// parseIPExact is Rust's `parse::<IpAddr>()`: no trimming, no zones.
func parseIPExact(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}

// anonymizeIP is the client network as CIDR text: IPv4 /24, IPv6 /48;
// IPv4-mapped IPv6 counts as IPv4.
func anonymizeIP(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.0/24", b[0], b[1], b[2])
	}
	p, _ := ip.Prefix(48)
	return p.Addr().String() + "/48"
}
