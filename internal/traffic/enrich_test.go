package traffic

import (
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic/geoip"
	"github.com/coollabsio/sentinel/internal/traffic/parser"
)

func sp(s string) *string    { return &s }
func fp(f float64) *float64  { return &f }
func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

// fakeGeo always resolves to country "ZZ".
type fakeGeo struct{}

func (fakeGeo) Locate(netip.Addr) (geoip.Location, bool) {
	return geoip.Location{Country: sp("ZZ")}, true
}
func (fakeGeo) Generation() uint64 { return 0 }

// fixedGeo returns one fixed location.
type fixedGeo struct{ loc geoip.Location }

func (g fixedGeo) Locate(netip.Addr) (geoip.Location, bool) { return g.loc, true }
func (fixedGeo) Generation() uint64                         { return 0 }

func berlin() geoip.Location {
	return geoip.Location{Country: sp("DE"), Subdivision: sp("BE"), City: sp("Berlin"), Lat: fp(52.52), Lon: fp(13.405)}
}

func enrichWith(loc geoip.Location) Enriched {
	ev := parser.RequestEvent{ClientIP: sp("1.2.3.4")}
	return NewEnricher(fixedGeo{loc}, 8).Enrich(&ev)
}

func strOf(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func eqStr(t *testing.T, got *string, want string, msg ...any) {
	t.Helper()
	if strOf(got) != want {
		t.Fatalf("got %q, want %q %v", strOf(got), want, msg)
	}
}

func eqIP(t *testing.T, got netip.Addr, want string, msg ...any) {
	t.Helper()
	if want == "" {
		if got.IsValid() {
			t.Fatalf("got %v, want none %v", got, msg)
		}
		return
	}
	if got != ip(want) {
		t.Fatalf("got %v, want %v %v", got, want, msg)
	}
}

func TestCfCountryWinsOverGeoip(t *testing.T) {
	ev := parser.RequestEvent{CFCountry: sp("US"), ClientIP: sp("172.18.0.1")}
	eqStr(t, NewEnricher(fakeGeo{}, 8).Enrich(&ev).Country, "US")
}

func TestFallsBackToGeoipWhenNoCf(t *testing.T) {
	ev := parser.RequestEvent{ClientIP: sp("1.2.3.4")}
	eqStr(t, NewEnricher(fakeGeo{}, 8).Enrich(&ev).Country, "ZZ")
}

func TestClientIpPrecedence(t *testing.T) {
	e := NewEnricher(NoGeo{}, 8)
	ev := parser.RequestEvent{CFConnectingIP: sp("10.0.0.1"), ForwardedIP: sp("10.0.0.2, 10.0.0.3"), ClientIP: sp("10.0.0.4")}
	eqIP(t, e.Enrich(&ev).ClientIP, "10.0.0.1")

	ev = parser.RequestEvent{ForwardedIP: sp("10.0.0.2, 10.0.0.3"), ClientIP: sp("10.0.0.4")}
	eqIP(t, e.Enrich(&ev).ClientIP, "10.0.0.2")

	ev = parser.RequestEvent{ClientIP: sp("10.0.0.4")}
	eqIP(t, e.Enrich(&ev).ClientIP, "10.0.0.4")
}

func TestPublicPeerForwardedIpIsUsed(t *testing.T) {
	ev := parser.RequestEvent{ClientIP: sp("8.8.8.8"), ForwardedIP: sp("1.2.3.4, 8.8.8.8")}
	eqIP(t, NewEnricher(NoGeo{}, 8).Enrich(&ev).ClientIP, "1.2.3.4")
}

func TestPublicPeerIgnoresSpoofedCloudflareHeaders(t *testing.T) {
	ev := parser.RequestEvent{ClientIP: sp("8.8.8.8"), CFConnectingIP: sp("1.2.3.4"), CFCountry: sp("US")}
	r := NewEnricher(fakeGeo{}, 8).Enrich(&ev)
	eqIP(t, r.ClientIP, "8.8.8.8")
	eqStr(t, r.Country, "ZZ")
}

func TestPublicPeerSpoofedCfIpFallsBackToForwardedIp(t *testing.T) {
	ev := parser.RequestEvent{ClientIP: sp("8.8.8.8"), CFConnectingIP: sp("1.2.3.4"), ForwardedIP: sp("5.6.7.8")}
	eqIP(t, NewEnricher(NoGeo{}, 8).Enrich(&ev).ClientIP, "5.6.7.8")
}

func TestCloudflarePeerTrustsCfConnectingIpAndCountry(t *testing.T) {
	ev := parser.RequestEvent{ClientIP: sp("172.70.1.1"), CFConnectingIP: sp("1.2.3.4"), CFCountry: sp("US"), ForwardedIP: sp("5.6.7.8")}
	r := NewEnricher(fakeGeo{}, 8).Enrich(&ev)
	eqIP(t, r.ClientIP, "1.2.3.4")
	eqStr(t, r.Country, "US")
}

func TestIpv6CloudflarePeerTrustsCfConnectingIp(t *testing.T) {
	ev := parser.RequestEvent{ClientIP: sp("2606:4700:10::1"), CFConnectingIP: sp("2001:db8::7")}
	eqIP(t, NewEnricher(NoGeo{}, 8).Enrich(&ev).ClientIP, "2001:db8::7")
}

func TestLocalPeersTrustCloudflareHeaders(t *testing.T) {
	e := NewEnricher(fakeGeo{}, 8)
	for _, peer := range []string{"172.18.0.1", "127.0.0.1", "::1", "fd00::1", "::ffff:10.0.0.1"} {
		ev := parser.RequestEvent{ClientIP: sp(peer), CFConnectingIP: sp("1.2.3.4"), CFCountry: sp("US")}
		r := e.Enrich(&ev)
		eqIP(t, r.ClientIP, "1.2.3.4", "peer", peer)
		eqStr(t, r.Country, "US", "peer", peer)
	}
}

func TestIpv4MappedPublicPeerIsUntrusted(t *testing.T) {
	ev := parser.RequestEvent{ClientIP: sp("::ffff:8.8.8.8"), CFConnectingIP: sp("1.2.3.4")}
	eqIP(t, NewEnricher(NoGeo{}, 8).Enrich(&ev).ClientIP, "::ffff:8.8.8.8")
}

func TestMissingPeerIgnoresCloudflareHeaders(t *testing.T) {
	ev := parser.RequestEvent{CFConnectingIP: sp("1.2.3.4"), CFCountry: sp("US")}
	r := NewEnricher(fakeGeo{}, 8).Enrich(&ev)
	eqIP(t, r.ClientIP, "")
	if r.Country != nil {
		t.Fatalf("country = %q", *r.Country)
	}
}

func TestUnparseablePeerIgnoresCloudflareHeaders(t *testing.T) {
	ev := parser.RequestEvent{ClientIP: sp("not-an-ip"), CFConnectingIP: sp("1.2.3.4"), ForwardedIP: sp("5.6.7.8")}
	eqIP(t, NewEnricher(NoGeo{}, 8).Enrich(&ev).ClientIP, "5.6.7.8")
}

func TestUnparseableHeaderIpFallsBackToPeer(t *testing.T) {
	ev := parser.RequestEvent{ClientIP: sp("10.0.0.4"), CFConnectingIP: sp("garbage"), ForwardedIP: sp("also-garbage")}
	eqIP(t, NewEnricher(NoGeo{}, 8).Enrich(&ev).ClientIP, "10.0.0.4")
}

func TestDetectsBotViaWoothee(t *testing.T) {
	ev := parser.RequestEvent{UserAgent: sp("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")}
	if !NewEnricher(NoGeo{}, 8).Enrich(&ev).Bot {
		t.Fatal("expected googlebot UA to be detected as a bot")
	}
}

func TestKnownAgentDetectedFromUaSubstring(t *testing.T) {
	ev := parser.RequestEvent{UserAgent: sp("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.1; +https://openai.com/gptbot")}
	r := NewEnricher(NoGeo{}, 8).Enrich(&ev)
	if r.AgentName != "GPTBot" {
		t.Fatalf("agent = %q, a UA containing GPTBot must resolve to the canonical agent name", r.AgentName)
	}
	if !r.Bot {
		t.Fatal("a matched known agent must imply bot traffic")
	}
}

func TestKnownAgentPrefersMoreSpecificTokenOverItsSubstring(t *testing.T) {
	e := NewEnricher(NoGeo{}, 8)
	for ua, want := range map[string]string{
		"Mozilla/5.0 (Applebot-Extended/0.1; +http://www.apple.com/go/applebot)": "Applebot-Extended",
		"Mozilla/5.0 (compatible; GrokBot/1.0)":                                  "GrokBot",
	} {
		ev := parser.RequestEvent{UserAgent: sp(ua)}
		if got := e.Enrich(&ev).AgentName; got != want {
			t.Fatalf("%q: agent = %q, want %q", ua, got, want)
		}
	}
}

func TestKnownAgentDoesNotFalsePositiveOnUnrelatedProductsContainingGrok(t *testing.T) {
	ev := parser.RequestEvent{UserAgent: sp("Mozilla/5.0 (Windows NT 10.0; Win64; x64) NotGrokClient/1.0 AppleWebKit/537.36 Chrome/91.0")}
	if got := NewEnricher(NoGeo{}, 8).Enrich(&ev).AgentName; got != "" {
		t.Fatalf("agent = %q, want none", got)
	}
}

func TestKnownAgentCoversRecentlyAddedAiLabs(t *testing.T) {
	e := NewEnricher(NoGeo{}, 8)
	cases := [][2]string{
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "ClaudeBot"},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-User/1.0; +https://docs.mistral.ai/robots)", "MistralAI-User"},
		{"DeepSeekBot/1.0 (+https://deepseek.com/deepseekbot)", "DeepSeekBot"},
		{"Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)", "PerplexityBot"},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Meta-ExternalFetcher/1.1)", "Meta-ExternalFetcher"},
		{"bigsur.ai (+https://www.bigsur.ai)", "bigsur.ai"},
	}
	for _, c := range cases {
		ev := parser.RequestEvent{UserAgent: sp(c[0])}
		if got := e.Enrich(&ev).AgentName; got != c[1] {
			t.Fatalf("UA %q should resolve to %s, got %q", c[0], c[1], got)
		}
	}
}

// A non-ASCII character that Unicode lowercases to an ASCII letter must not
// complete a token (Rust lowercases ASCII only).
func TestKnownAgentLowercasesAsciiOnly(t *testing.T) {
	ev := parser.RequestEvent{UserAgent: sp("TiKToKspider/1.0")}
	if got := NewEnricher(NoGeo{}, 8).Enrich(&ev).AgentName; got != "" {
		t.Fatalf("agent = %q, want none", got)
	}
}

func TestNormalBrowserHasNoAgentNameAndIsNotABot(t *testing.T) {
	ev := parser.RequestEvent{UserAgent: sp("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36")}
	r := NewEnricher(NoGeo{}, 8).Enrich(&ev)
	if r.AgentName != "" || r.Bot {
		t.Fatalf("agent = %q bot = %v", r.AgentName, r.Bot)
	}
}

func TestUaCacheMemoizes(t *testing.T) {
	e := NewEnricher(NoGeo{}, 8)
	ev := parser.RequestEvent{UserAgent: sp("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36")}
	first, second := e.Enrich(&ev), e.Enrich(&ev)
	if first.UA.Browser != second.UA.Browser || first.UA.Browser == "" {
		t.Fatalf("browsers %q / %q", first.UA.Browser, second.UA.Browser)
	}
}

func TestCityKeyJoinsThePartsAndReplacesPipes(t *testing.T) {
	for _, c := range []struct {
		country string
		sub     *string
		city    string
		want    string
	}{
		{"DE", sp("BE"), "Berlin", "DE|BE|Berlin"},
		{"SG", nil, "Singapore", "SG||Singapore"},
		{"US", sp("A|B"), "C|D", "US|A B|C D"},
	} {
		if got := CityKey(c.country, c.sub, c.city); got != c.want {
			t.Fatalf("got %q, want %q", got, c.want)
		}
	}
}

func coordsOf(t *testing.T, r Enriched) *store.LatLon {
	t.Helper()
	if r.City == nil {
		t.Fatal("no city")
	}
	return r.City.Coords
}

func TestCityComesFromTheLookupWithCoordinates(t *testing.T) {
	r := enrichWith(berlin())
	eqStr(t, r.Country, "DE")
	if r.City == nil || r.City.Key != "DE|BE|Berlin" || r.City.Coords == nil || *r.City.Coords != (store.LatLon{Lat: 52.52, Lon: 13.405}) {
		t.Fatalf("city = %+v", r.City)
	}
}

func TestACountryWithNoCityGivesNoCity(t *testing.T) {
	loc := berlin()
	loc.City = nil
	r := enrichWith(loc)
	eqStr(t, r.Country, "DE")
	if r.City != nil {
		t.Fatalf("city = %+v", r.City)
	}
}

func TestNoCountryGivesNoCity(t *testing.T) {
	loc := berlin()
	loc.Country = nil
	if r := enrichWith(loc); r.City != nil {
		t.Fatalf("city = %+v", r.City)
	}
}

func TestCoordinatesThatAreNotFiniteAreDropped(t *testing.T) {
	loc := berlin()
	loc.Lat = fp(math.NaN())
	r := enrichWith(loc)
	if r.City.Key != "DE|BE|Berlin" || r.City.Coords != nil {
		t.Fatalf("city = %+v", r.City)
	}
}

func TestOneMissingCoordinateDropsBoth(t *testing.T) {
	loc := berlin()
	loc.Lon = nil
	if c := coordsOf(t, enrichWith(loc)); c != nil {
		t.Fatalf("coords = %+v", c)
	}
}

func TestTheCfCountryHeaderDoesNotChangeTheCityKey(t *testing.T) {
	ev := parser.RequestEvent{CFCountry: sp("US"), ClientIP: sp("172.18.0.1")}
	r := NewEnricher(fixedGeo{berlin()}, 8).Enrich(&ev)
	eqStr(t, r.Country, "US")
	if r.City.Key != "DE|BE|Berlin" {
		t.Fatalf("key = %q", r.City.Key)
	}
}

func TestNoGeoGivesNoCity(t *testing.T) {
	ev := parser.RequestEvent{ClientIP: sp("1.2.3.4")}
	if r := NewEnricher(NoGeo{}, 8).Enrich(&ev); r.City != nil {
		t.Fatalf("city = %+v", r.City)
	}
}

func TestCoordinatesOutsideTheMapRangeAreDropped(t *testing.T) {
	for _, c := range [][2]float64{{90.1, 0}, {-90.1, 0}, {0, 180.1}, {0, -180.1}} {
		loc := berlin()
		loc.Lat, loc.Lon = fp(c[0]), fp(c[1])
		if got := coordsOf(t, enrichWith(loc)); got != nil {
			t.Fatalf("%v: coords = %+v", c, got)
		}
	}
	for _, c := range [][2]float64{{90, 180}, {-90, -180}} {
		loc := berlin()
		loc.Lat, loc.Lon = fp(c[0]), fp(c[1])
		if got := coordsOf(t, enrichWith(loc)); got == nil || *got != (store.LatLon{Lat: c[0], Lon: c[1]}) {
			t.Fatalf("%v: coords = %+v", c, got)
		}
	}
}

// countingGeo counts lookups; tests swap its answer and generation as a
// database swap would.
type countingGeo struct {
	calls      atomic.Int64
	generation atomic.Uint64
	mu         sync.Mutex
	loc        *geoip.Location
}

func newCountingGeo(generation uint64, loc *geoip.Location) *countingGeo {
	g := &countingGeo{loc: loc}
	g.generation.Store(generation)
	return g
}

func (g *countingGeo) swap(generation uint64, loc *geoip.Location) {
	g.mu.Lock()
	g.loc = loc
	g.mu.Unlock()
	g.generation.Store(generation)
}

func (g *countingGeo) Locate(netip.Addr) (geoip.Location, bool) {
	g.calls.Add(1)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.loc == nil {
		return geoip.Location{}, false
	}
	return *g.loc, true
}

func (g *countingGeo) Generation() uint64 { return g.generation.Load() }

func eventFrom(clientIP string) *parser.RequestEvent {
	return &parser.RequestEvent{ClientIP: sp(clientIP)}
}

func TestARepeatedIpIsLookedUpOnce(t *testing.T) {
	b := berlin()
	geo := newCountingGeo(1, &b)
	e := NewEnricher(geo, 8)
	first := e.Enrich(eventFrom("1.2.3.4"))
	second := e.Enrich(eventFrom("1.2.3.4"))
	e.Enrich(eventFrom("5.6.7.8"))

	if n := geo.calls.Load(); n != 2 {
		t.Fatalf("calls = %d", n)
	}
	if strOf(first.Country) != strOf(second.Country) || first.City.Key != second.City.Key || second.City.Key != "DE|BE|Berlin" {
		t.Fatalf("first %+v second %+v", first, second)
	}
}

func TestANewGenerationLooksTheIpUpAgain(t *testing.T) {
	b := berlin()
	geo := newCountingGeo(1, &b)
	e := NewEnricher(geo, 8)
	e.Enrich(eventFrom("1.2.3.4"))

	paris := berlin()
	paris.Country, paris.Subdivision, paris.City = sp("FR"), nil, sp("Paris")
	geo.swap(2, &paris)
	r := e.Enrich(eventFrom("1.2.3.4"))

	if n := geo.calls.Load(); n != 2 {
		t.Fatalf("calls = %d", n)
	}
	eqStr(t, r.Country, "FR")
	if r.City.Key != "FR||Paris" {
		t.Fatalf("key = %q", r.City.Key)
	}
}

func TestLookupsBeforeTheFirstLoadAreNotCached(t *testing.T) {
	geo := newCountingGeo(0, nil)
	e := NewEnricher(geo, 8)
	for range 2 {
		if r := e.Enrich(eventFrom("1.2.3.4")); r.Country != nil {
			t.Fatalf("country = %q", *r.Country)
		}
	}
	if n := geo.calls.Load(); n != 2 {
		t.Fatalf("calls = %d", n)
	}

	b := berlin()
	geo.swap(1, &b)
	r := e.Enrich(eventFrom("1.2.3.4"))
	eqStr(t, r.Country, "DE")
	if r.City.Key != "DE|BE|Berlin" {
		t.Fatalf("key = %q", r.City.Key)
	}
}

func TestACachedLookupKeepsTheCfCountryRules(t *testing.T) {
	b := berlin()
	geo := newCountingGeo(1, &b)
	e := NewEnricher(geo, 8)
	ev := eventFrom("172.18.0.1")
	e.Enrich(ev)

	ev.CFCountry = sp("US")
	withCF := e.Enrich(ev)
	ev.CFCountry = nil
	withoutCF := e.Enrich(ev)

	if n := geo.calls.Load(); n != 1 {
		t.Fatalf("calls = %d", n)
	}
	eqStr(t, withCF.Country, "US")
	if withCF.City.Key != "DE|BE|Berlin" {
		t.Fatalf("key = %q", withCF.City.Key)
	}
	eqStr(t, withoutCF.Country, "DE")
}

// The enrich halves of two Rust parser tests: the parser package checks the
// event fields, these check the resolved client IP.
func TestMissingClientIpFallsBackToRemoteIp(t *testing.T) {
	line := `{"ts":1.0,"status":200,"duration":0.001,"request":{"remote_ip":"203.0.113.9","method":"GET","uri":"/","host":"h.example.com","proto":"HTTP/1.1","headers":{"X-Forwarded-For":["1.2.3.4"]}}}`
	ev, ok := parser.ParseCaddy([]byte(line))
	if !ok || ev.ForwardedIP != nil {
		t.Fatalf("parse ok=%v forwarded=%v", ok, ev.ForwardedIP)
	}
	eqIP(t, NewEnricher(NoGeo{}, 8).Enrich(&ev).ClientIP, "203.0.113.9")
}

func TestLoggedXffIsForwardedIpFromPublicPeer(t *testing.T) {
	line := `{"ClientHost":"203.0.113.9","DownstreamContentSize":0,"DownstreamStatus":200,"Duration":1000000,"RequestContentSize":0,"RequestHost":"app.example.com","RequestMethod":"GET","RequestPath":"/","RequestProtocol":"HTTP/1.1","RequestScheme":"https","RouterName":"https-0-jc4wsgs@docker","StartUTC":"2026-08-09T12:00:00.000000000Z","request_X-Forwarded-For":"198.51.100.4, 203.0.113.9"}`
	ev, ok := parser.ParseTraefik([]byte(line))
	if !ok {
		t.Fatal("parse failed")
	}
	eqStr(t, ev.ClientIP, "203.0.113.9")
	eqIP(t, NewEnricher(NoGeo{}, 8).Enrich(&ev).ClientIP, "198.51.100.4")
}
