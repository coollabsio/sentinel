package parser

import (
	"math"
	"testing"
)

func TestParsesTraefikLine(t *testing.T) {
	ev := mustParse(t, ParseTraefik, fixtureLine(t, "traefik.jsonl", 0))
	eq(t, "method", ev.Method, "GET")
	eq(t, "status", ev.Status, 200)
	eq(t, "app", ev.App, "jc4wsgs")
	eq(t, "cf_country", deref(ev.CFCountry), any("US"))
	if math.Abs(ev.DurationMs-12.5) >= 0.01 {
		t.Errorf("duration_ms = %v, want ~12.5", ev.DurationMs)
	}
}

func TestParseAppUuidStripsSchemeIndexProvider(t *testing.T) {
	for name, want := range map[string]string{
		"https-0-jc4wsgs@docker": "jc4wsgs",
		"http-12-abc-def@docker": "abc-def",
		"api@internal":           "",
	} {
		got, ok := ParseAppUUID(name)
		if got != want || ok != (want != "") {
			t.Errorf("ParseAppUUID(%q) = %q, %v; want %q", name, got, ok, want)
		}
	}
}

func TestStripsQueryFromPath(t *testing.T) {
	ev := mustParse(t, ParseTraefik, fixtureLine(t, "traefik.jsonl", 1))
	eq(t, "path", ev.Path, "/x")
	eq(t, "status", ev.Status, 404)
	eq(t, "cf_country", deref(ev.CFCountry), nil)
}

func TestMalformedLineReturnsNone(t *testing.T) {
	if _, ok := ParseTraefik([]byte("not json")); ok {
		t.Error("parsed garbage")
	}
}

func TestInternalRouterIsDropped(t *testing.T) {
	line := `{"ClientAddr":"10.0.0.5:54321","ClientHost":"10.0.0.5","DownstreamContentSize":512,"DownstreamStatus":200,"Duration":1000000,"RequestContentSize":0,"RequestHost":"traefik.example.com","RequestMethod":"GET","RequestPath":"/dashboard/","RequestProtocol":"HTTP/1.1","RequestScheme":"https","RouterName":"api@internal","StartUTC":"2026-08-09T12:00:10.000000000Z","time":"2026-08-09T12:00:10Z"}`
	if _, ok := ParseTraefik([]byte(line)); ok {
		t.Error("api@internal parsed")
	}
}

// The Rust test also runs the event through the enricher; that half belongs
// to the enrich package.
func TestLoggedXffIsForwardedIpFromPublicPeer(t *testing.T) {
	line := `{"ClientHost":"203.0.113.9","DownstreamContentSize":0,"DownstreamStatus":200,"Duration":1000000,"RequestContentSize":0,"RequestHost":"app.example.com","RequestMethod":"GET","RequestPath":"/","RequestProtocol":"HTTP/1.1","RequestScheme":"https","RouterName":"https-0-jc4wsgs@docker","StartUTC":"2026-08-09T12:00:00.000000000Z","request_X-Forwarded-For":"198.51.100.4, 203.0.113.9"}`
	ev := mustParse(t, ParseTraefik, []byte(line))
	eq(t, "client_ip", deref(ev.ClientIP), any("203.0.113.9"))
	eq(t, "forwarded_ip", deref(ev.ForwardedIP), any("198.51.100.4, 203.0.113.9"))
}
