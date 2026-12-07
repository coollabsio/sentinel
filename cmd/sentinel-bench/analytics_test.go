package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/traffic"
	"github.com/coollabsio/sentinel/internal/traffic/parser"
)

func mustParse(t *testing.T, line string) parser.RequestEvent {
	t.Helper()
	ev, ok := parser.ParseLine(parser.Traefik, []byte(line))
	if !ok {
		t.Fatalf("line did not parse: %s", line)
	}
	return ev
}

func TestGeneratedTraefikLinesParseWithRequestedCardinality(t *testing.T) {
	lines := generateLines(12, 3, 4, 1_700_000_000_000, 100)
	if len(lines) != 12 {
		t.Fatalf("got %d lines, want 12", len(lines))
	}
	apps, paths := map[string]bool{}, map[string]bool{}
	for _, line := range lines {
		ev := mustParse(t, line)
		apps[ev.App] = true
		paths[ev.Path] = true
	}
	if len(apps) != 3 || len(paths) != 4 {
		t.Fatalf("apps=%d paths=%d, want 3 and 4", len(apps), len(paths))
	}
}

func TestCfHeaderMixIsDeterministic(t *testing.T) {
	cases := []struct {
		i    uint
		pct  uint8
		want bool
	}{{0, 50, true}, {49, 50, true}, {50, 50, false}, {99, 50, false}, {0, 100, true}, {0, 0, false}}
	for _, c := range cases {
		if got := lineUsesCFHeader(c.i, c.pct); got != c.want {
			t.Errorf("lineUsesCFHeader(%d, %d) = %v, want %v", c.i, c.pct, got, c.want)
		}
	}
}

func TestMixedLinesIncludeCfAndGeoipPaths(t *testing.T) {
	withCF, withoutCF := 0, 0
	for i, line := range generateLines(100, 2, 2, 1_700_000_000_000, 50) {
		ev := mustParse(t, line)
		if lineUsesCFHeader(uint(i), 50) {
			if ev.CFCountry == nil {
				t.Errorf("line %d should have CF country", i)
			}
			withCF++
			continue
		}
		if ev.CFCountry != nil {
			t.Errorf("line %d should omit CF country for GeoIP path", i)
		}
		if ev.ClientIP == nil {
			t.Fatalf("line %d needs ClientHost for GeoIP", i)
		}
		if strings.HasPrefix(*ev.ClientIP, "203.0.113.") {
			t.Errorf("line %d: GeoIP path should not use TEST-NET IPs", i)
		}
		withoutCF++
	}
	if withCF != 50 || withoutCF != 50 {
		t.Fatalf("with_cf=%d without_cf=%d, want 50 each", withCF, withoutCF)
	}
}

// The CF path must reach the enricher's trusted-header branch, or
// --cf-header-pct measures GeoIP misses instead.
func TestCfLinesAreTrustedByTheEnricher(t *testing.T) {
	enricher := traffic.NewEnricher(traffic.NoGeo{}, 8)
	for _, line := range generateLines(10, 1, 1, 1_700_000_000_000, 100) {
		ev := mustParse(t, line)
		en := enricher.Enrich(&ev)
		if en.Country == nil || ev.CFCountry == nil || *en.Country != *ev.CFCountry {
			t.Fatalf("country %v, want CF country %v", en.Country, ev.CFCountry)
		}
	}
}

func TestAnalyticsUrlsCoverEachQuerySurface(t *testing.T) {
	want := [4]string{
		"/api/traffic/apps",
		"/api/app/app-1/traffic/overview",
		"/api/app/app-1/traffic/paths?limit=50",
		"/api/app/app-1/traffic/breakdown/country?limit=50",
	}
	if got := analyticsPaths("app-1"); got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestStressQueryMixCyclesAcrossAllAnalyticsEndpoints(t *testing.T) {
	expected := analyticsPaths("app-1")
	var actual, repeated []string
	for i := range uint(8) {
		actual = append(actual, stressPath("app-1", i))
		repeated = append(repeated, expected[i%4])
	}
	if !slices.Equal(actual, repeated) {
		t.Fatalf("got %v, want %v", actual, repeated)
	}
}

func TestStressRateBudgetDistributesLinesOverTicks(t *testing.T) {
	for _, c := range []struct{ rate, want uint }{{1_000, 100}, {1, 1}, {0, 0}} {
		if got := linesPerTick(c.rate, 100*time.Millisecond); got != c.want {
			t.Errorf("linesPerTick(%d) = %d, want %d", c.rate, got, c.want)
		}
	}
}

func TestStressProfilesScaleTheActiveLoad(t *testing.T) {
	cases := []struct {
		p       profile
		elapsed time.Duration
		want    float64
	}{
		{profileRamp, 5 * time.Second, 0.5},
		{profileBurst, 1 * time.Second, 1.0},
		{profileBurst, 3 * time.Second, 0.1},
		{profileMixed, 3 * time.Second, 1.0},
	}
	for _, c := range cases {
		if got := stressFactor(c.p, c.elapsed, 10*time.Second); got != c.want {
			t.Errorf("stressFactor(%v, %v) = %v, want %v", c.p, c.elapsed, got, c.want)
		}
	}
}

func TestIngestionWaitCrossesAMinuteBoundary(t *testing.T) {
	if got := ingestionWaitSecs(5); got != 70 {
		t.Errorf("ingestionWaitSecs(5) = %d, want 70", got)
	}
	if got := ingestionWaitSecs(120); got != 120 {
		t.Errorf("ingestionWaitSecs(120) = %d, want 120", got)
	}
}

func TestLiveOverviewPathUsesTheAPIDateLayout(t *testing.T) {
	got := liveOverviewPath(1_700_000_000_123)
	want := "/api/app/bench-app-0/traffic/overview?from=2023-11-14T21:14:20Z&to=2023-11-14T23:12:20Z"
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
