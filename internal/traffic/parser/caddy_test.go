package parser

import (
	"math"
	"testing"
)

func TestParsesCaddyLine(t *testing.T) {
	ev := mustParse(t, ParseCaddy, fixtureLine(t, "caddy.jsonl", 0))
	eq(t, "method", ev.Method, "GET")
	eq(t, "host", ev.Host, "app.example.com")
	eq(t, "app", ev.App, ev.Host)
	eq(t, "tls_version", deref(ev.TLSVersion), any("1.3"))
	eq(t, "scheme", ev.Scheme, "https")
	eq(t, "path", ev.Path, "/api/status")
	eq(t, "status", ev.Status, 200)
	eq(t, "cf_country", deref(ev.CFCountry), any("DE"))
	if math.Abs(ev.DurationMs-1.234) >= 0.001 {
		t.Errorf("duration_ms = %v, want ~1.234", ev.DurationMs)
	}
}

func TestPlainHttpLineHasNoTls(t *testing.T) {
	ev := mustParse(t, ParseCaddy, fixtureLine(t, "caddy.jsonl", 1))
	eq(t, "scheme", ev.Scheme, "http")
	eq(t, "tls_version", deref(ev.TLSVersion), nil)
	eq(t, "method", ev.Method, "POST")
	eq(t, "status", ev.Status, 500)
	eq(t, "path", ev.Path, "/webhook")
}

func TestJsonEscapedFieldsStillParseAndDecode(t *testing.T) {
	t.Run("caddy", func(t *testing.T) {
		ev := mustParse(t, ParseCaddy, fixtureLine(t, "caddy.jsonl", 2))
		eq(t, "path", ev.Path, "/search")
		eq(t, "host", ev.Host, "app.example.com")
		eq(t, "referer", deref(ev.Referer), any(`https://ref.example.com/a?x=1&y=2 "quoted" back\slash`))
		eq(t, "status", ev.Status, 200)
	})
	t.Run("traefik", func(t *testing.T) {
		ev := mustParse(t, ParseTraefik, fixtureLine(t, "traefik.jsonl", 2))
		eq(t, "path", ev.Path, "/search")
		eq(t, "app", ev.App, "jc4wsgs")
		eq(t, "referer", deref(ev.Referer), any(`https://ref.example.com/a?x=1&y=2<b> "quoted" back\slash`))
		eq(t, "method", ev.Method, "GET")
		eq(t, "status", ev.Status, 200)
	})
}

func TestCoolifyAppIdOverridesHostAttribution(t *testing.T) {
	ev := mustParse(t, ParseCaddy, fixtureLine(t, "caddy.jsonl", 3))
	eq(t, "host", ev.Host, "app.example.com")
	eq(t, "app", ev.App, "jc4wsgs")
}

func TestEmptyCoolifyAppIdFallsBackToHost(t *testing.T) {
	line := `{"ts":1.0,"status":200,"duration":0.001,"coolify_app_id":"","request":{"method":"GET","uri":"/","host":"h.example.com","proto":"HTTP/1.1","headers":{}}}`
	ev := mustParse(t, ParseCaddy, []byte(line))
	eq(t, "app", ev.App, "h.example.com")
	eq(t, "app", ev.App, ev.Host)
}

func TestUsesClientIpAndIgnoresRawXffHeader(t *testing.T) {
	line := `{"ts":1.0,"status":200,"duration":0.001,"request":{"remote_ip":"203.0.113.9","client_ip":"198.51.100.4","method":"GET","uri":"/","host":"h.example.com","proto":"HTTP/1.1","headers":{"X-Forwarded-For":["1.2.3.4"]}}}`
	ev := mustParse(t, ParseCaddy, []byte(line))
	eq(t, "client_ip", deref(ev.ClientIP), any("203.0.113.9"))
	eq(t, "forwarded_ip", deref(ev.ForwardedIP), any("198.51.100.4"))
}

// The Rust test also runs the event through the enricher; that half belongs
// to the enrich package.
func TestMissingClientIpFallsBackToRemoteIp(t *testing.T) {
	line := `{"ts":1.0,"status":200,"duration":0.001,"request":{"remote_ip":"203.0.113.9","method":"GET","uri":"/","host":"h.example.com","proto":"HTTP/1.1","headers":{"X-Forwarded-For":["1.2.3.4"]}}}`
	ev := mustParse(t, ParseCaddy, []byte(line))
	eq(t, "forwarded_ip", deref(ev.ForwardedIP), nil)
	eq(t, "client_ip", deref(ev.ClientIP), any("203.0.113.9"))
}

func TestDetectDistinguishesProxies(t *testing.T) {
	if p, ok := Detect(fixtureLine(t, "traefik.jsonl", 0)); !ok || p != Traefik {
		t.Errorf("traefik line: Detect = %v, %v", p, ok)
	}
	if p, ok := Detect(fixtureLine(t, "caddy.jsonl", 0)); !ok || p != Caddy {
		t.Errorf("caddy line: Detect = %v, %v", p, ok)
	}
}
