package main

// Traffic-analytics pipeline and query benchmark.

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic"
	"github.com/coollabsio/sentinel/internal/traffic/geoip"
	"github.com/coollabsio/sentinel/internal/traffic/parser"
)

// geoipIPPool is the number of distinct synthetic clients on the GeoIP path.
const geoipIPPool = 2048

// geoipIP is a deterministic public IPv4 address for line i. The pool spreads
// over the whole address space, so lookups reach many countries and cities as
// real traffic does. (Public DNS resolvers are anycast and have no city.)
func geoipIP(i uint) netip.Addr {
	hash := (uint32(i%geoipIPPool) + 1) * 2_654_435_761
	a := byte(hash>>24) % 224
	// Keep out of reserved, private, documentation and multicast space.
	switch a {
	case 0, 10, 100, 127, 169, 172, 192, 198, 203:
		a = 8
	}
	return netip.AddrFrom4([4]byte{a, byte(hash >> 16), byte(hash >> 8), byte(hash)})
}

var cfCountries = [...]string{"US", "DE", "FR", "JP", "BR", "IN", "GB", "AU", "CA", "NL"}

type analyticsOpts struct {
	target            targetOpts
	events            uint
	apps              uint
	paths             uint
	minutes           uint
	topn              uint
	queryIterations   uint
	accessLog         string // "" skips the live phases
	stressDuration    uint64
	stressConcurrency uint
	stressLogRate     uint
	maxErrorPct       float64
	maxP99Ms          float64
	stressProfile     profile
	// cfHeaderPct is the percent of lines that carry request_Cf-Ipcountry;
	// the rest omit it so enrichment falls through to GeoIP.
	cfHeaderPct  uint8
	noGeoip      bool
	requireGeoip bool
	// geoipDir holds downloaded .mmdb files during in-process bootstrap.
	geoipDir            string
	geoipDbURL          string
	geoipMaxmindKey     string
	geoipMaxmindEdition string
}

func defaultAnalyticsOpts(t targetOpts) analyticsOpts {
	return analyticsOpts{
		target:              t,
		events:              100_000,
		apps:                10,
		paths:               100,
		minutes:             1_440,
		topn:                50,
		queryIterations:     100,
		stressDuration:      30,
		stressConcurrency:   64,
		stressLogRate:       1_000,
		maxErrorPct:         1.0,
		cfHeaderPct:         50,
		geoipDir:            defaultGeoipDir(),
		geoipDbURL:          os.Getenv("GEOIP_DB_URL"),
		geoipMaxmindKey:     os.Getenv("GEOIP_MAXMIND_LICENSE_KEY"),
		geoipMaxmindEdition: envOr("GEOIP_MAXMIND_EDITION", "GeoLite2-Country"),
	}
}

// lineUsesCFHeader reports whether line i of a stream includes a Cloudflare
// country header.
func lineUsesCFHeader(i uint, cfHeaderPct uint8) bool {
	return i%100 < uint(min(cfHeaderPct, 100))
}

// generateLines builds deterministic Traefik JSON lines with a mixed CF /
// GeoIP country path:
//   - CF path (lineUsesCFHeader): a local-proxy ClientHost with
//     request_Cf-Ipcountry and a public request_Cf-Connecting-Ip, so the
//     country comes from the trusted header and the city from GeoIP.
//   - GeoIP path: no CF headers and a public ClientHost a real GeoIP
//     database resolves.
func generateLines(count, apps, paths uint, tsMs int64, cfHeaderPct uint8) []string {
	apps, paths = max(apps, 1), max(paths, 1)
	statuses := [...]int{200, 200, 200, 302, 404, 500}
	const ua = "Mozilla/5.0 Chrome/120.0"
	lines := make([]string, count)
	for i := range count {
		app := fmt.Sprintf("bench-app-%d", i%apps)
		path := fmt.Sprintf("/bench/path/%d", i%paths)
		status := statuses[i%6]
		size := 512 + i%4096
		duration := 1_000_000 + (i%100)*10_000
		reqSize := i % 1024
		hostN := i % apps
		ip := geoipIP(i)
		if lineUsesCFHeader(i, cfHeaderPct) {
			// As in production: the peer is the local proxy, so the enricher
			// trusts the CF headers; the visitor is public.
			peer := fmt.Sprintf("10.0.0.%d", i%250+1)
			country := cfCountries[i%uint(len(cfCountries))]
			lines[i] = fmt.Sprintf(`{"ClientHost":"%s","DownstreamContentSize":%d,"DownstreamStatus":%d,"Duration":%d,"RequestContentSize":%d,"RequestHost":"app%d.example.test","RequestMethod":"GET","RequestPath":"%s?n=%d","RequestProtocol":"HTTP/1.1","RequestScheme":"https","RouterName":"https-0-%s@docker","StartUTC":"2026-08-10T00:00:00Z","TLSVersion":"1.3","request_Cf-Connecting-Ip":"%s","request_Cf-Ipcountry":"%s","request_User-Agent":"%s","time":"2026-08-10T00:00:00Z","bench_ts_ms":%d}`,
				peer, size, status, duration, reqSize, hostN, path, i, app, ip, country, ua, tsMs)
		} else {
			lines[i] = fmt.Sprintf(`{"ClientHost":"%s","DownstreamContentSize":%d,"DownstreamStatus":%d,"Duration":%d,"RequestContentSize":%d,"RequestHost":"app%d.example.test","RequestMethod":"GET","RequestPath":"%s?n=%d","RequestProtocol":"HTTP/1.1","RequestScheme":"https","RouterName":"https-0-%s@docker","StartUTC":"2026-08-10T00:00:00Z","TLSVersion":"1.3","request_User-Agent":"%s","time":"2026-08-10T00:00:00Z","bench_ts_ms":%d}`,
				ip, size, status, duration, reqSize, hostN, path, i, app, ua, tsMs)
		}
	}
	return lines
}

func analyticsPaths(app string) [4]string {
	return [4]string{
		"/api/traffic/apps",
		"/api/app/" + app + "/traffic/overview",
		"/api/app/" + app + "/traffic/paths?limit=50",
		"/api/app/" + app + "/traffic/breakdown/country?limit=50",
	}
}

func stressPath(app string, tick uint) string { return analyticsPaths(app)[tick%4] }

func linesPerTick(rate uint, tick time.Duration) uint {
	if rate == 0 {
		return 0
	}
	return max(uint(math.Ceil(float64(rate)*tick.Seconds())), 1)
}

// ingestionWaitSecs waits long enough for a minute window to close and flush.
func ingestionWaitSecs(configured uint64) uint64 { return max(configured, 70) }

func stressFactor(p profile, elapsed, total time.Duration) float64 {
	switch p {
	case profileRamp:
		return min(max(elapsed.Seconds()/max(total.Seconds(), 0.001), 0.01), 1)
	case profileBurst:
		if uint64(elapsed/time.Second)%4 < 2 {
			return 1
		}
		return 0.1
	}
	return 1
}

// liveOverviewPath asks for bench-app-0 over now +-59 minutes. The API takes
// whole seconds only (YYYY-MM-DDTHH:MM:SSZ); the Rust harness sent RFC 3339
// with milliseconds, which the API rejects, so its phase E never saw ingestion.
func liveOverviewPath(nowMs int64) string {
	const layout = "2006-01-02T15:04:05Z"
	now := time.UnixMilli(nowMs).UTC()
	return fmt.Sprintf("/api/app/bench-app-0/traffic/overview?from=%s&to=%s",
		now.Add(-59*time.Minute).Format(layout), now.Add(59*time.Minute).Format(layout))
}

// percentileMs sorts samples and returns the floor-indexed percentile.
func percentileMs(samples []time.Duration, pct int) float64 {
	if len(samples) == 0 {
		return 0
	}
	slices.Sort(samples)
	return ms(samples[(len(samples)-1)*pct/100])
}

func trafficSettings(o *analyticsOpts) config.TrafficSettings {
	return config.TrafficSettings{
		Enabled:             true,
		AccessLogPath:       "/dev/null",
		ProxyType:           "traefik",
		TopN:                50,
		IPMode:              config.IPModeFull,
		Retention1mHours:    48,
		Retention1hDays:     30,
		Retention1dDays:     395,
		AnalyticsFile:       ":memory:",
		GeoipEnabled:        true,
		GeoipDbURL:          o.geoipDbURL,
		GeoipMaxmindKey:     o.geoipMaxmindKey,
		GeoipMaxmindEdition: o.geoipMaxmindEdition,
		GeoipRefreshDays:    30,
	}
}

func loadGeoip(w io.Writer, o *analyticsOpts) (traffic.GeoLookup, error) {
	if o.noGeoip {
		fmt.Fprintln(w, "[geoip] disabled (--no-geoip); CF-header lines only get country")
		return traffic.NoGeo{}, nil
	}
	if err := os.MkdirAll(o.geoipDir, 0o755); err != nil {
		return nil, err
	}
	cfg := trafficSettings(o)
	// What a restart does: map the database a previous run left on disk.
	started := time.Now()
	if geo := geoip.OpenCached(cfg, o.geoipDir); geo != nil {
		fmt.Fprintf(w, "[geoip] reused from disk in %.2fms (delete %s to measure a download)\n", ms(time.Since(started)), o.geoipDir)
		return geo, nil
	}

	fmt.Fprintf(w, "[geoip] bootstrapping into %s (candidates=%d)\n", o.geoipDir, len(geoip.ResolveSources(cfg)))
	started = time.Now()
	geo, err := geoip.Bootstrap(context.Background(), cfg, o.geoipDir)
	if err != nil {
		if o.requireGeoip {
			return nil, fmt.Errorf("geoip bootstrap failed and --require-geoip set: %w", err)
		}
		fmt.Fprintf(w, "[geoip] bootstrap failed (%v); continuing with NoGeo\n", err)
		return traffic.NoGeo{}, nil
	}
	fmt.Fprintf(w, "[geoip] downloaded in %.2fms\n", ms(time.Since(started)))
	attribution, ok := geo.Attribution()
	if !ok {
		attribution = "(unrecognized source)"
	}
	fmt.Fprintf(w, "[geoip] loaded: %s\n", attribution)
	return geo, nil
}

func waitLiveGeoip(w io.Writer, client *http.Client, base, token string, timeout time.Duration, require bool) error {
	deadline := time.Now().Add(timeout)
	for {
		if resp, err := get(client, base+"/api/traffic/attribution", token); err == nil {
			var body struct {
				Attribution *string `json:"attribution"`
			}
			ok := resp.StatusCode >= 200 && resp.StatusCode <= 299 && json.NewDecoder(resp.Body).Decode(&body) == nil
			resp.Body.Close()
			if ok && body.Attribution != nil {
				fmt.Fprintf(w, "[geoip] live attribution ready: %s\n", *body.Attribution)
				return nil
			}
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	const msg = "live Sentinel GeoIP attribution is null (database not loaded or GEOIP_ENABLED=false)"
	if require {
		return errors.New(msg)
	}
	fmt.Fprintf(w, "[geoip] WARN: %s; GeoIP-path lines will lack country\n", msg)
	return nil
}

func runAnalytics(w io.Writer, o *analyticsOpts) error {
	fmt.Fprintln(w, "=== Traffic analytics benchmark ===")
	fmt.Fprintf(w, "events=%d apps=%d paths=%d minutes=%d topn=%d query_iterations=%d cf_header_pct=%d%%\n",
		o.events, o.apps, o.paths, o.minutes, o.topn, o.queryIterations, min(o.cfHeaderPct, 100))

	lookup, err := loadGeoip(w, o)
	if err != nil {
		return err
	}
	enricher := traffic.NewEnricher(lookup, 1024)
	topn := int(o.topn)

	const now = int64(1_700_000_000_000)
	lines := generateLines(o.events, o.apps, o.paths, now, o.cfHeaderPct)
	agg := traffic.NewAggregator(topn, config.IPModeFull)
	var cfCountry, geoipCountry, unresolved, city uint64
	started := time.Now()
	for i, line := range lines {
		ev, ok := parser.ParseLine(parser.Traefik, []byte(line))
		if !ok {
			return errors.New("generated Traefik line did not parse")
		}
		en := enricher.Enrich(&ev)
		switch {
		case en.Country == nil:
			unresolved++
		case lineUsesCFHeader(uint(i), o.cfHeaderPct):
			cfCountry++
		default:
			geoipCountry++
		}
		if en.City != nil && en.City.Coords != nil {
			city++
		}
		agg.Record(&ev, &en)
	}
	ingest := time.Since(started)
	fmt.Fprintf(w, "[A] parse+enrich+aggregate: %.2fms (%.0f events/s) cf_country=%d geoip_country=%d unresolved=%d city=%d\n",
		ms(ingest), float64(o.events)/max(ingest.Seconds(), 1e-9), cfCountry, geoipCountry, unresolved, city)
	if o.requireGeoip && o.cfHeaderPct < 100 && geoipCountry == 0 && o.events > 0 {
		return errors.New("expected GeoIP-resolved countries for non-CF lines but got none (--require-geoip)")
	}

	st, err := store.OpenAnalyticsInMemory()
	if err != nil {
		return err
	}
	defer st.Close()
	rollup := agg.TakeRollup(now - now%60_000)
	started = time.Now()
	if err := st.FlushWindowWithCoords(rollup.Stats, rollup.Paths, rollup.Breakdown, rollup.CityCoords); err != nil {
		return err
	}
	fmt.Fprintf(w, "[B] flush: rows=%d city_coords=%d elapsed=%.2fms\n",
		len(rollup.Stats)+len(rollup.Paths)+len(rollup.Breakdown), len(rollup.CityCoords), ms(time.Since(started)))

	// Seed closed minute buckets through the real parser/aggregator/store path.
	const hour = int64(1_699_999_200_000) // aligned and safely before now
	for minute := range max(o.minutes, 60) {
		bucket := hour - int64(minute)*60_000
		a := traffic.NewAggregator(topn, config.IPModeFull)
		for _, line := range generateLines(max(o.apps, 1)*2, o.apps, o.paths, bucket, o.cfHeaderPct) {
			if ev, ok := parser.ParseLine(parser.Traefik, []byte(line)); ok {
				en := enricher.Enrich(&ev)
				a.Record(&ev, &en)
			}
		}
		r := a.TakeRollup(bucket)
		if err := st.FlushWindowWithCoords(r.Stats, r.Paths, r.Breakdown, r.CityCoords); err != nil {
			return err
		}
	}
	started = time.Now()
	hRows, err := traffic.Compact1mTo1h(st, now, topn)
	if err != nil {
		return err
	}
	hElapsed := time.Since(started)
	started = time.Now()
	// Daily compaction holds hour rows one full day past their day, so look
	// two days ahead; otherwise nothing reaches the D1 tier that [D] queries.
	const queryTo = now + 2*86_400_000
	dRows, err := traffic.Compact1hTo1d(st, queryTo, topn)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "[C] compaction: 1m->1h rows=%d %.2fms; 1h->1d rows=%d %.2fms\n", hRows, ms(hElapsed), dRows, ms(time.Since(started)))

	const app = "bench-app-0"
	queries := [5]func() error{
		func() error { _, err := st.StatsRange(store.TierD1, app, 0, queryTo); return err },
		func() error { _, err := st.PathsRange(store.TierD1, app, 0, queryTo, 1_000_000); return err },
		func() error {
			_, err := st.BreakdownRange(store.TierD1, app, "country", 0, queryTo, 1_000_000)
			return err
		},
		// What the API does for the city map: rows merged by value, the top
		// topn by requests (ties on value), then coordinates.
		func() error {
			rows, err := st.BreakdownRange(store.TierD1, app, "city", 0, queryTo, 1_000_000)
			if err != nil {
				return err
			}
			byValue := map[string]int64{}
			for _, r := range rows {
				byValue[r.Value] = satAdd(byValue[r.Value], r.Requests)
			}
			values := make([]string, 0, len(byValue))
			for v := range byValue {
				values = append(values, v)
			}
			slices.SortFunc(values, func(a, b string) int {
				return cmp.Or(cmp.Compare(byValue[b], byValue[a]), cmp.Compare(a, b))
			})
			_, err = st.CityCoords(values[:min(len(values), topn)])
			return err
		},
		func() error { _, err := st.Apps(); return err },
	}
	samples := make([]time.Duration, 0, o.queryIterations*5)
	started = time.Now()
	for range o.queryIterations {
		for _, q := range queries {
			t := time.Now()
			if err := q(); err != nil {
				return err
			}
			samples = append(samples, time.Since(t))
		}
	}
	fmt.Fprintf(w, "[D] store queries: n=%d total=%.2fms p50=%.3fms p95=%.3fms p99=%.3fms\n",
		len(samples), ms(time.Since(started)), percentileMs(samples, 50), percentileMs(samples, 95), percentileMs(samples, 99))

	if o.accessLog == "" {
		fmt.Fprintln(w, "[E] end-to-end: SKIPPED (pass --access-log for a running traffic-enabled Sentinel)")
		return nil
	}
	if err := runEndToEnd(w, o, lines); err != nil {
		return err
	}
	if o.stressDuration > 0 {
		return runLiveStress(w, o)
	}
	return nil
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

// overviewRequests is bench-app-0's request count over the last hour, false
// when it cannot be read.
func overviewRequests(client *http.Client, base, token string) (uint64, bool) {
	resp, err := get(client, base+liveOverviewPath(time.Now().UnixMilli()), token)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	var body struct {
		Requests json.Number `json:"requests"`
	}
	if json.NewDecoder(resp.Body).Decode(&body) != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(body.Requests.String(), 10, 64)
	return n, err == nil
}

// ticker calls tick at start and every period after, catching up on missed
// periods without waiting (tokio's default interval behavior), until done
// returns true.
func ticker(period time.Duration, done func() bool, tick func() error) error {
	next := time.Now()
	for !done() {
		time.Sleep(time.Until(next))
		next = next.Add(period)
		if err := tick(); err != nil {
			return err
		}
	}
	return nil
}

func runLiveStress(w io.Writer, o *analyticsOpts) error {
	client := newClient(o.target.timeoutSecs)
	base := normalizeBase(o.target.base)
	token := o.target.token
	baseline, _ := overviewRequests(client, base, token)
	stressStarted := time.Now()
	total := time.Duration(o.stressDuration) * time.Second
	deadline := stressStarted.Add(total)
	running := func() bool { return time.Now().Before(deadline) }
	var ok, failed, written, healthFailed atomic.Uint64
	var latMu sync.Mutex
	var latencies []time.Duration

	writerErr := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(o.accessLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			writerErr <- err
			return
		}
		defer f.Close()
		const tick = 100 * time.Millisecond
		var sequence int64
		writerErr <- ticker(tick, func() bool { return !running() }, func() error {
			factor := stressFactor(o.stressProfile, time.Since(stressStarted), total)
			perTick := linesPerTick(uint(float64(o.stressLogRate)*factor), tick)
			bw := bufio.NewWriter(f)
			for _, line := range generateLines(perTick, 10, 100, 1_700_000_000_000+sequence, o.cfHeaderPct) {
				bw.WriteString(line)
				bw.WriteByte('\n')
				sequence++
			}
			if err := bw.Flush(); err != nil {
				return err
			}
			written.Add(uint64(perTick))
			return nil
		})
	}()

	peak := max(o.stressConcurrency, 1)
	var wg sync.WaitGroup
	for worker := range peak {
		wg.Go(func() {
			tick := worker
			for running() {
				active := max(uint(math.Ceil(float64(peak)*stressFactor(o.stressProfile, time.Since(stressStarted), total))), 1)
				if worker >= active {
					time.Sleep(20 * time.Millisecond)
					continue
				}
				started := time.Now()
				resp, err := get(client, base+stressPath("bench-app-0", tick), token)
				if err == nil && resp.StatusCode >= 200 && resp.StatusCode <= 299 {
					ok.Add(1)
					latMu.Lock()
					if len(latencies) < 1_000_000 {
						latencies = append(latencies, time.Since(started))
					}
					latMu.Unlock()
				} else {
					failed.Add(1)
				}
				if err == nil {
					resp.Body.Close()
				}
				tick++
			}
		})
	}
	wg.Go(func() {
		_ = ticker(2*time.Second, func() bool { return !running() }, func() error {
			resp, err := client.Get(base + "/api/health")
			if err == nil {
				resp.Body.Close()
			}
			if err != nil || resp.StatusCode < 200 || resp.StatusCode > 299 {
				healthFailed.Add(1)
			}
			return nil
		})
	})
	if err := <-writerErr; err != nil {
		return err
	}
	wg.Wait()

	okN, failedN := ok.Load(), failed.Load()
	queries := okN + failedN
	errorPct := float64(failedN) * 100 / float64(max(queries, 1))
	writtenN := written.Load()
	p99 := percentileMs(latencies, 99)
	want := baseline + writtenN/10
	ingestionDeadline := time.Now().Add(time.Duration(ingestionWaitSecs(o.target.timeoutSecs)) * time.Second)
	var observed uint64
	for time.Now().Before(ingestionDeadline) {
		observed, _ = overviewRequests(client, base, token)
		if observed >= want {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	healthFailures := healthFailed.Load()
	var delta uint64
	if observed > baseline {
		delta = observed - baseline
	}
	fmt.Fprintf(w, "[F] live stress: profile=%v duration=%ds concurrency=%d target_log_rate=%d/s written=%d queries=%d query_rps=%.0f errors=%.2f%% p99=%.2fms health_failures=%d observed_app0_delta=%d\n",
		o.stressProfile, o.stressDuration, o.stressConcurrency, o.stressLogRate, writtenN, queries,
		float64(queries)/float64(max(o.stressDuration, 1)), errorPct, p99, healthFailures, delta)
	if errorPct > o.maxErrorPct || (o.maxP99Ms > 0 && p99 > o.maxP99Ms) || healthFailures > 0 || observed < want {
		return errors.New("analytics stress thresholds failed")
	}
	return nil
}

func runEndToEnd(w io.Writer, o *analyticsOpts, lines []string) error {
	client := newClient(o.target.timeoutSecs)
	base := normalizeBase(o.target.base)
	token := o.target.token

	if !o.noGeoip {
		// GeoIP bootstrap is deferred until after the API is up; wait so the
		// live mix exercises real lookups rather than racing empty enrichment.
		wait := time.Duration(min(ingestionWaitSecs(o.target.timeoutSecs), 90)) * time.Second
		if err := waitLiveGeoip(w, client, base, token, wait, o.requireGeoip); err != nil {
			return err
		}
	}

	baseline, _ := overviewRequests(client, base, token)
	started := time.Now()
	f, err := os.OpenFile(o.accessLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	bw := bufio.NewWriter(f)
	for _, line := range lines {
		bw.WriteString(line)
		bw.WriteByte('\n')
	}
	err = errors.Join(bw.Flush(), f.Close())
	if err != nil {
		return err
	}

	expected := baseline + uint64(uint(len(lines))/max(o.apps, 1))
	deadline := time.Now().Add(time.Duration(ingestionWaitSecs(o.target.timeoutSecs)) * time.Second)
	for {
		if n, _ := overviewRequests(client, base, token); n >= expected {
			break
		}
		if !time.Now().Before(deadline) {
			return errors.New("analytics ingestion was not visible before timeout")
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Fprintf(w, "[E] end-to-end ingestion visible after %.2fms\n", ms(time.Since(started)))
	for _, path := range analyticsPaths("bench-app-0") {
		durations := make([]time.Duration, 0, o.queryIterations)
		for range o.queryIterations {
			t := time.Now()
			resp, err := get(client, base+path, token)
			if err != nil {
				return err
			}
			d := time.Since(t)
			resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode > 299 {
				return fmt.Errorf("analytics endpoint %s returned %s", path, statusText(resp.StatusCode))
			}
			durations = append(durations, d)
		}
		fmt.Fprintf(w, "    %s: p50=%.3fms p95=%.3fms p99=%.3fms\n",
			path, percentileMs(durations, 50), percentileMs(durations, 95), percentileMs(durations, 99))
	}
	return nil
}

// statusText renders a status as "404 Not Found", like reqwest's StatusCode.
func statusText(code int) string {
	return strconv.Itoa(code) + " " + http.StatusText(code)
}
