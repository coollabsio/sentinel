package traffic

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic/geoip"
	"github.com/coollabsio/sentinel/internal/traffic/parser"
)

const svcApp = "jc4wsgs"

func traefikLine(path string, status int, secs int) string {
	return fmt.Sprintf(`{"ClientAddr":"10.0.0.5:54321","ClientHost":"10.0.0.5","DownstreamContentSize":512,"DownstreamStatus":%d,"Duration":12500000,"RequestContentSize":0,"RequestHost":"app.example.com","RequestMethod":"GET","RequestPath":"%s","RequestProtocol":"HTTP/1.1","RequestScheme":"https","RouterName":"https-0-%s@docker","StartUTC":"2026-08-09T12:00:%02d.000000000Z","TLSVersion":"1.3","request_Cf-Connecting-Ip":"203.0.113.7","request_Cf-Ipcountry":"US","request_User-Agent":"curl/8.4.0","time":"2026-08-09T12:00:00Z"}`,
		status, path, svcApp, secs)
}

func testConfig(accessLogPath string, sampleThreshold uint32) *config.Config {
	cfg := config.LoadForTest()
	cfg.Traffic = config.TrafficSettings{
		Enabled:             true,
		AccessLogPath:       accessLogPath,
		ProxyType:           "auto",
		TopN:                50,
		IPMode:              config.IPModeFull,
		SampleThreshold:     sampleThreshold,
		Retention1mHours:    48,
		Retention1hDays:     30,
		Retention1dDays:     395,
		AnalyticsFile:       "./db/analytics.sqlite",
		GeoipMaxmindEdition: "GeoLite2-Country",
		GeoipRefreshDays:    30,
	}
	return cfg
}

func newLog(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.log")
	ok(t, os.WriteFile(path, nil, 0o644))
	return path
}

func totalRequests(t *testing.T, s *store.AnalyticsStore) int64 {
	t.Helper()
	var total int64
	for _, r := range must(s.StatsRange(store.TierM1, svcApp, 0, math.MaxInt64)) {
		total += r.Requests
	}
	return total
}

// waitFor polls get until it reaches want or the deadline passes, so no
// assertion depends on one fixed sleep.
func waitFor[T int64 | uint64](get func() T, want T) T {
	deadline := time.Now().Add(5 * time.Second)
	for {
		if v := get(); v >= want || time.Now().After(deadline) {
			return v
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// start runs svc and returns a stop function that cancels it and waits for
// Run to return.
func start(t *testing.T, svc *Service) (stop func(), done <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan struct{})
	go func() {
		svc.Run(ctx)
		close(ch)
	}()
	stop = func() {
		cancel()
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("Run must return promptly after shutdown")
		}
	}
	t.Cleanup(cancel)
	return stop, ch
}

func TestFullPipelineFlushesTailedLinesToTheStore(t *testing.T) {
	const n = 5
	log := newLog(t)
	s := openStore(t)
	svc := newServiceWithIntervals(testConfig(log, 0), s, NoGeo{}, 100, 10*time.Millisecond, 10*time.Millisecond)
	stop, _ := start(t, svc)

	for i := range n {
		appendFile(t, log, traefikLine("/api/users", 200, i)+"\n")
	}
	got := waitFor(func() int64 { return totalRequests(t, s) }, n)
	eqInt(t, got, n, "every tailed line must reach the 1m stats tier")
	stop()
}

func TestShutdownFlushesThePartialWindowBeforeReturning(t *testing.T) {
	const n = 3
	log := newLog(t)
	s := openStore(t)
	// A 10-minute window: only the shutdown path can persist these rows.
	svc := newServiceWithIntervals(testConfig(log, 0), s, NoGeo{}, 600_000, 5*time.Millisecond, 5*time.Millisecond)
	stop, _ := start(t, svc)

	for i := range n {
		appendFile(t, log, traefikLine("/", 200, i)+"\n")
	}
	eqInt(t, waitFor(svc.processed.Load, n), n, "all lines must be recorded before shutdown")
	eqInt(t, totalRequests(t, s), 0, "the window is still open")

	stop()
	eqInt(t, totalRequests(t, s), n, "the partial window must be flushed before Run returns")
}

func TestAutoDetectLocksInOnlyOnASuccessfulDetection(t *testing.T) {
	svc := NewService(testConfig(newLog(t), 0), openStore(t), NoGeo{})
	eqInt(t, svc.proxy, parser.Auto, "config said auto")

	svc.processLine([]byte("this is not json at all"))
	eqInt(t, svc.proxy, parser.Auto, "a failed detection must not lock the proxy type in")
	eqInt(t, svc.dropped.Load(), 1)

	svc.processLine([]byte(traefikLine("/", 200, 0)))
	eqInt(t, svc.proxy, parser.Traefik, "a successful detection locks the proxy type in")
	eqInt(t, svc.processed.Load(), 1)
}

func TestUserAgentExclusionsApplyBeforeSamplingAndRollup(t *testing.T) {
	traefik := traefikLine("/", 200, 0)
	caddy := `{"ts":1786276800,"status":200,"duration":0.001,"coolify_app_id":"jc4wsgs","request":{"method":"GET","uri":"/","host":"app.example.com","proto":"HTTP/1.1","headers":{"User-Agent":["curl/8.4.0"]}}}`
	for _, tc := range []struct {
		proxy   string
		line    string
		missing string
	}{
		{"traefik", traefik, strings.Replace(traefik, `"request_User-Agent":"curl/8.4.0",`, "", 1)},
		{"caddy", caddy, strings.Replace(caddy, `"User-Agent":["curl/8.4.0"]`, "", 1)},
	} {
		t.Run(tc.proxy, func(t *testing.T) {
			cfg := testConfig(newLog(t), 1)
			cfg.Traffic.ProxyType = tc.proxy
			cfg.Traffic.ExcludedUserAgents = []string{"uptimerobot", "uptime-kuma"}
			db := openStore(t)
			svc := NewService(cfg, db, NoGeo{})
			t.Cleanup(func() { _ = svc.tailer.Close() })

			svc.processLine([]byte(strings.Replace(tc.line, "curl/8.4.0", "Mozilla/5.0 (UptimeRobot/2.0)", 1)))
			svc.processLine([]byte(strings.Replace(tc.line, "curl/8.4.0", "UPTIME-KUMA/1.0", 1)))
			eqInt(t, svc.sampleCount, 0, "excluded requests must leave the sampling budget available")
			svc.processLine([]byte(tc.line))
			svc.sampleThreshold = 0
			svc.processLine([]byte(tc.missing))
			svc.flush(svc.aggregator.TakeRollup(svc.currentBucket), svc.currentBucket)

			eqInt(t, totalRequests(t, db), 2, "ordinary requests and requests without a User-Agent")
			eqInt(t, svc.excluded.Load(), 2)
			rows := must(db.BreakdownRange(store.TierM1, svcApp, "useragent", 0, math.MaxInt64, 10))
			if len(rows) != 1 || rows[0].Value != "curl/8.4.0" {
				t.Fatalf("user agents in rollup = %+v, want only curl/8.4.0", rows)
			}
		})
	}
}

func TestSamplingHardCapsEventsPerSecond(t *testing.T) {
	line := []byte(traefikLine("/", 200, 0))
	// Retried when the five calls straddle a second boundary, which resets
	// the cap.
	for {
		svc := NewService(testConfig(newLog(t), 2), openStore(t), NoGeo{})
		sec := nowMS() / 1000
		for range 5 {
			svc.processLine(line)
		}
		if nowMS()/1000 != sec {
			continue
		}
		var recorded int64
		for _, r := range svc.aggregator.TakeRollup(0).Stats {
			recorded += r.Requests
		}
		eqInt(t, recorded, 2, "at most sample_threshold events per second")
		eqInt(t, svc.dropped.Load(), 3, "sampled-away events count as dropped")
		return
	}
}

func TestABackwardClockStepStillClosesTheWindow(t *testing.T) {
	svc := NewService(testConfig(newLog(t), 0), openStore(t), NoGeo{})
	svc.currentBucket = 600_000
	check := func(now, wantClosed int64, wantOK bool, wantCurrent int64) {
		t.Helper()
		closed, ok := svc.takeClosedBucket(now)
		if ok != wantOK || (ok && closed != wantClosed) || svc.currentBucket != wantCurrent {
			t.Fatalf("takeClosedBucket(%d) = %d,%v current %d", now, closed, ok, svc.currentBucket)
		}
	}
	check(600_000, 0, false, 600_000)
	check(660_000, 600_000, true, 660_000)
	check(540_000, 660_000, true, 540_000)
	check(600_000, 540_000, true, 600_000)
}

func TestProxyTypeParsingIsCaseInsensitiveAndDefaultsToAuto(t *testing.T) {
	for in, want := range map[string]parser.ProxyType{
		"traefik": parser.Traefik, "TRAEFIK": parser.Traefik, "Caddy": parser.Caddy,
		"auto": parser.Auto, "nginx": parser.Auto,
	} {
		eqInt(t, parseProxyType(in), want, in)
	}
}

func TestDefaultWindowBucketingMatchesTheAggregator(t *testing.T) {
	for _, ts := range []int64{0, 1, 59_999, 60_000, 90_000, 1_786_000_123_456} {
		eqInt(t, bucketOf(ts, defaultWindowMS), BucketOf(ts))
	}
}

func TestAMissingAccessLogIsRetriedUntilItAppears(t *testing.T) {
	const n = 3
	log := filepath.Join(t.TempDir(), "access.log")
	s := openStore(t)
	svc := newServiceWithIntervals(testConfig(log, 0), s, NoGeo{}, 600_000, 5*time.Millisecond, 5*time.Millisecond)
	svc.openRetryInitial, svc.openRetryMax = 5*time.Millisecond, 20*time.Millisecond
	if svc.tailer != nil {
		t.Fatal("the access log does not exist yet")
	}
	eqInt(t, svc.lastOpenErr, syscall.ENOENT)
	stop, done := start(t, svc)

	time.Sleep(50 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("the ingest task must stay alive")
	default:
	}
	var content strings.Builder
	for i := range n {
		content.WriteString(traefikLine("/", 200, i) + "\n")
	}
	ok(t, os.WriteFile(log, []byte(content.String()), 0o644))
	eqInt(t, waitFor(svc.processed.Load, n), n, "lines written before the late open must be ingested")

	appendFile(t, log, traefikLine("/", 200, 9)+"\n")
	eqInt(t, waitFor(svc.processed.Load, n+1), n+1, "lines appended after the open must be ingested")

	stop()
	eqInt(t, totalRequests(t, s), n+1)
}

func TestShutdownEndsTheOpenRetryWait(t *testing.T) {
	log := filepath.Join(t.TempDir(), "missing", "access.log")
	s := openStore(t)
	svc := NewService(testConfig(log, 0), s, NoGeo{})
	svc.openRetryInitial, svc.openRetryMax = time.Hour, time.Hour
	if svc.tailer != nil {
		t.Fatal("tailer opened")
	}
	stop, done := start(t, svc)
	time.Sleep(20 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("Run must wait, not give up")
	default:
	}
	stop()
	eqInt(t, totalRequests(t, s), 0)
}

// Rust treats a dropped watch sender as shutdown; in Go both are a
// cancelled context, here cancelled before Run even starts waiting.
func TestADroppedShutdownSenderEndsTheOpenRetryWait(t *testing.T) {
	log := filepath.Join(t.TempDir(), "access.log")
	svc := NewService(testConfig(log, 0), openStore(t), NoGeo{})
	svc.openRetryInitial, svc.openRetryMax = time.Hour, time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run must return promptly after cancellation")
	}
}

func TestAnExistingAccessLogIsOpenedAtEof(t *testing.T) {
	log := newLog(t)
	ok(t, os.WriteFile(log, []byte(traefikLine("/old", 200, 0)+"\n"), 0o644))
	s := openStore(t)
	svc := newServiceWithIntervals(testConfig(log, 0), s, NoGeo{}, 600_000, 5*time.Millisecond, 5*time.Millisecond)
	if svc.tailer == nil || svc.lastOpenErr != 0 {
		t.Fatalf("an existing log opens at once: err %v", svc.lastOpenErr)
	}
	stop, _ := start(t, svc)
	appendFile(t, log, traefikLine("/new", 200, 1)+"\n")
	eqInt(t, waitFor(svc.processed.Load, 1), 1)
	stop()
	eqInt(t, totalRequests(t, s), 1, "only the line appended after startup is ingested")
}

func TestOpenRetryDelayDoublesUpToTheCap(t *testing.T) {
	delay := openRetryInitial
	seen := []int64{int64(delay / time.Second)}
	for range 7 {
		delay = nextOpenRetryDelay(delay, openRetryMax)
		seen = append(seen, int64(delay/time.Second))
	}
	if want := []int64{1, 2, 4, 8, 16, 30, 30, 30}; !slices.Equal(seen, want) {
		t.Fatalf("got %v", seen)
	}
}

func breakdownValues(t *testing.T, s *store.AnalyticsStore, dim string) []string {
	t.Helper()
	var out []string
	for _, r := range must(s.BreakdownRange(store.TierH1, svcApp, dim, 0, math.MaxInt64, 10)) {
		out = append(out, r.Value)
	}
	return out
}

func TestBuildDeletesStoredIpsThatTheIpModeDoesNotAllow(t *testing.T) {
	s := openStore(t)
	row := func(v string) store.BreakdownRow {
		return store.BreakdownRow{Bucket: 60_000, App: svcApp, Dimension: "ip", Value: v, Requests: 1}
	}
	ok(t, s.WriteRows(store.TierH1, nil, nil, []store.BreakdownRow{row("203.0.113.7"), row("203.0.113.0/24")}))

	cfg := testConfig("/nonexistent/access.log", 0)
	cfg.Traffic.IPMode = config.IPModeAnonymized
	newServiceWithIntervals(cfg, s, NoGeo{}, 100, 10*time.Millisecond, 10*time.Millisecond)
	if got := breakdownValues(t, s, "ip"); !slices.Equal(got, []string{"203.0.113.0/24"}) {
		t.Fatalf("got %v", got)
	}

	cfg.Traffic.IPMode = config.IPModeOff
	newServiceWithIntervals(cfg, s, NoGeo{}, 100, 10*time.Millisecond, 10*time.Millisecond)
	if got := breakdownValues(t, s, "ip"); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestBuildDeletesStoredCitiesInOffIpMode(t *testing.T) {
	s := openStore(t)
	ok(t, s.WriteRows(store.TierH1, nil, nil, []store.BreakdownRow{
		{Bucket: 60_000, App: svcApp, Dimension: "city", Value: "DE|BE|Berlin", Requests: 1},
	}))
	cfg := testConfig("/nonexistent/access.log", 0)
	for _, mode := range []config.IPMode{config.IPModeFull, config.IPModeAnonymized} {
		cfg.Traffic.IPMode = mode
		newServiceWithIntervals(cfg, s, NoGeo{}, 100, 10*time.Millisecond, 10*time.Millisecond)
		if got := breakdownValues(t, s, "city"); !slices.Equal(got, []string{"DE|BE|Berlin"}) {
			t.Fatalf("mode %v: got %v", mode, got)
		}
	}
	cfg.Traffic.IPMode = config.IPModeOff
	newServiceWithIntervals(cfg, s, NoGeo{}, 100, 10*time.Millisecond, 10*time.Millisecond)
	if got := breakdownValues(t, s, "city"); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

type berlinGeo struct{}

func (berlinGeo) Locate(netip.Addr) (geoip.Location, bool) { return berlin(), true }
func (berlinGeo) Generation() uint64                       { return 0 }

func TestTheFlushWritesCityRowsAndCoordinates(t *testing.T) {
	log := newLog(t)
	s := openStore(t)
	svc := newServiceWithIntervals(testConfig(log, 0), s, berlinGeo{}, 100, 10*time.Millisecond, 10*time.Millisecond)
	stop, _ := start(t, svc)
	appendFile(t, log, traefikLine("/", 200, 1)+"\n")
	eqInt(t, waitFor(func() int64 { return totalRequests(t, s) }, 1), 1)
	stop()

	coords := must(s.CityCoords([]string{"DE|BE|Berlin"}))
	if c, ok := coords["DE|BE|Berlin"]; !ok || c != (store.LatLon{Lat: 52.52, Lon: 13.405}) {
		t.Fatalf("coords = %+v", coords)
	}
}
