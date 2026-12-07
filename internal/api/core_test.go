package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/coollabsio/sentinel/internal/serdejson"
)

func TestParsesTheGoLayout(t *testing.T) {
	for in, want := range map[string]int64{
		"1970-01-01T00:00:00Z": 0,
		"2023-11-14T22:13:20Z": 1_700_000_000_000,
	} {
		if got, err := parseBound(in); err != nil || got != want {
			t.Errorf("parseBound(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
}

func TestRejectsMalformedBounds(t *testing.T) {
	for _, bad := range []string{
		"2023-11-14",
		"2023-11-14T22:13:20",       // missing Z
		"2023-11-14T22:13:20+01:00", // offset not accepted by the Go layout
		"not-a-date",
		"",
	} {
		if _, err := parseBound(bad); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}

// Captured from the Rust binary (time 0.3 without large-dates).
func TestParseBoundMatchesTheRustTimeCrate(t *testing.T) {
	accepted := map[string]int64{
		"+2026-01-01T00:00:00Z": 1_767_225_600_000,
		"-0001-01-01T00:00:00Z": -62_198_755_200_000,
		"-0000-01-01T00:00:00Z": -62_167_219_200_000,
		"-9999-01-01T00:00:00Z": -377_705_116_800_000,
		"0000-02-29T00:00:00Z":  -62_162_121_600_000,
		"2024-02-29T00:00:00Z":  1_709_164_800_000,
	}
	for in, want := range accepted {
		if got, err := parseBound(in); err != nil || got != want {
			t.Errorf("parseBound(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"+009999-01-01T00:00:00Z", "+012026-01-01T00:00:00Z", "-10000-01-01T00:00:00Z",
		"1900-02-29T00:00:00Z", "2026-02-29T00:00:00Z", "2026-04-31T00:00:00Z",
		"2026-01-01T24:00:00Z", "2026-01-01T00:60:00Z", "9999-12-31T23:59:60Z",
		"2026-01-01T00:00:00Zx", "2026-01-01t00:00:00Z", "2026-01-01T00:00:00z",
		"2026-00-01T00:00:00Z", "2026-01-00T00:00:00Z", "2026-1-01T00:00:00Z",
		"２026-01-01T00:00:00Z", "2026-01-01T00:00:00.5Z", " 2026-01-01T00:00:00Z",
	} {
		if _, err := parseBound(bad); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}

// Captured from the Rust binary: the time crate's layout, "" outside ±9999.
func TestFormatMillisMatchesTheRustTimeCrate(t *testing.T) {
	for ms, want := range map[int64]string{
		0:                    "1970-01-01T00:00:00Z",
		-1:                   "1969-12-31T23:59:59Z",
		-62_135_596_800_000:  "0001-01-01T00:00:00Z",
		-62_167_219_200_001:  "-0001-12-31T23:59:59Z",
		253_402_300_799_999:  "9999-12-31T23:59:59Z",
		253_402_300_800_000:  "",
		-377_705_116_800_000: "-9999-01-01T00:00:00Z",
		-377_705_116_800_001: "",
	} {
		if got := formatMillis(ms); got != want {
			t.Errorf("formatMillis(%d) = %q, want %q", ms, got, want)
		}
	}
}

// Rust `{:.2}`: exact decimal value, ties to even, "inf" spelled out.
func TestFixed2MatchesRustFormatting(t *testing.T) {
	for v, want := range map[float64]string{
		0.125: "0.12", 2.675: "2.67", 1.005: "1.00", 99.995: "100.00", 0.375: "0.38",
		-0.001: "-0.00", 1.5e21: "1500000000000000000000.00",
	} {
		if got := fixed2(v); got != want {
			t.Errorf("fixed2(%v) = %s, want %s", v, got, want)
		}
	}
	inf := 1e308
	inf *= 10
	if fixed2(inf) != "inf" || fixed2(-inf) != "-inf" {
		t.Errorf("infinities: %s %s", fixed2(inf), fixed2(-inf))
	}
}

func marshalToMap(t *testing.T, v any) map[string]any {
	t.Helper()
	body, err := serdejson.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCpuUsageSerializesPercentAsString(t *testing.T) {
	j := marshalToMap(t, cpuUsage{Time: "1700000000000", Percent: "42.50"})
	if _, ok := j["time"].(string); !ok {
		t.Error("time must be a string")
	}
	if _, ok := j["percent"].(string); !ok {
		t.Error("percent MUST be a string in /history")
	}
	if _, present := j["human_friendly_time"]; present {
		t.Error("human_friendly_time must be omitted when absent")
	}
}

func TestMemUsageSerializesNumbersAndCamelCasePercent(t *testing.T) {
	j := marshalToMap(t, memUsage{
		Time: "1700000000000", Total: 16_000_000_000, Available: 8_000_000_000,
		Used: 7_000_000_000, UsedPercent: 43.75, Free: 1_000_000_000,
	})
	if _, ok := j["time"].(string); !ok {
		t.Error("time must be a string")
	}
	for _, k := range []string{"total", "used", "free", "usedPercent"} {
		if _, ok := j[k].(float64); !ok {
			t.Errorf("%s must be numeric", k)
		}
	}
	if _, present := j["used_percent"]; present {
		t.Error("snake_case key must not appear")
	}
}

func TestHumanFriendlyTimeIsIncludedWhenPresent(t *testing.T) {
	hft := "1970-01-01T00:00:00Z"
	j := marshalToMap(t, cpuUsage{Time: "0", Percent: "1.00", HumanFriendlyTime: &hft})
	if j["human_friendly_time"] != hft {
		t.Fatalf("got %v", j["human_friendly_time"])
	}
}

func TestHealthAndVersionNeedNoToken(t *testing.T) {
	h := Router(testState(t, memoryStore(t), nil))
	for _, uri := range []string{"/api/health", "/api/version"} {
		if code := do(h, http.MethodGet, uri, nil).Code; code != http.StatusOK {
			t.Errorf("%s: %d", uri, code)
		}
	}
}

func TestRequireTokenMiddlewareRunsBeforeRouting(t *testing.T) {
	h := Router(testState(t, memoryStore(t), nil))
	if code := do(h, http.MethodGet, "/api/cpu/history", nil).Code; code != http.StatusUnauthorized {
		t.Errorf("missing token must be rejected before routing: %d", code)
	}
	if code := do(h, http.MethodGet, "/api/cpu/history", bearer("wrong-token")).Code; code != http.StatusUnauthorized {
		t.Errorf("incorrect token must be rejected: %d", code)
	}
}

func TestComparesEqualAndUnequalInputs(t *testing.T) {
	h := Router(testState(t, memoryStore(t), nil))
	for header, want := range map[string]int{
		"Bearer " + testToken:          http.StatusOK,
		"Bearer " + testToken[:5]:      http.StatusUnauthorized,
		"Bearer " + testToken + "x":    http.StatusUnauthorized,
		"Bearer secreT":                http.StatusUnauthorized,
		"":                             http.StatusUnauthorized,
		"Bearer " + testToken + "\x7f": http.StatusUnauthorized,
	} {
		if code := do(h, http.MethodGet, "/api/push-status", http.Header{"Authorization": {header}}).Code; code != want {
			t.Errorf("Authorization %q: %d, want %d", header, code, want)
		}
	}
}

// Routing behavior a client can see, captured from the Rust (axum 0.8)
// binary with curl --path-as-is.
func TestRoutingMatchesAxum(t *testing.T) {
	st := testState(t, memoryStore(t), nil)
	st.Config.Debug = true
	h := Router(st)
	const textPlain = "text/plain; charset=utf-8"
	for _, c := range []struct {
		method, uri string
		auth        bool
		status      int
		contentType string
		allow       string
		body        string
	}{
		{"POST", "/api/health", true, 405, "", "GET,HEAD", ""},
		{"POST", "/api/cpu/history", true, 405, "", "GET,HEAD", ""},
		{"PUT", "/api/cpu/history", false, 401, "application/json", "GET,HEAD", `{"error":"Unauthorized"}`},
		{"OPTIONS", "/api/summary", true, 405, "", "GET,HEAD", ""},
		{"HEAD", "/api/health", true, 200, textPlain, "", ""},
		{"GET", "/api/nope", true, 404, "", "", ""},
		{"POST", "/api/nope", true, 404, "", "", ""},
		{"GET", "/api/nope", false, 401, "application/json", "", `{"error":"Unauthorized"}`},
		{"GET", "/", true, 404, "", "", ""},
		{"GET", "/api/cpu/current/", true, 404, "", "", ""},
		{"GET", "/api//health", true, 404, "", "", ""},
		{"GET", "/api/./health", false, 401, "application/json", "", `{"error":"Unauthorized"}`},
		{"GET", "/api/%68ealth", false, 401, "application/json", "", `{"error":"Unauthorized"}`},
		{"GET", "/api/%68ealth", true, 404, "", "", ""},
		{"GET", "/api/health?x=1", false, 200, textPlain, "", "ok"},
		{"GET", "/api/cpu/history?from=a&from=b", true, 400, textPlain, "", "Failed to deserialize query string: duplicate field `from`"},
		{"GET", "/api/cpu/history?from=&from=", true, 400, textPlain, "", "Failed to deserialize query string: duplicate field `from`"},
		{"GET", "/api/cpu/history?fr%6Fm=&from=", true, 400, textPlain, "", "Failed to deserialize query string: duplicate field `from`"},
		{"GET", "/api/disk/history?mount=a&mount=b", true, 400, textPlain, "", "Failed to deserialize query string: duplicate field `mount`"},
		{"GET", "/api/disk/history?mount=a&mount=b&to=1&to=2", true, 400, textPlain, "", "Failed to deserialize query string: duplicate field `to`"},
		{"GET", "/api/cpu/history?bucket_ms=1&bucket_ms=2", true, 400, textPlain, "", "Failed to deserialize query string: duplicate field `bucket_ms`"},
		{"GET", "/api/cpu/history?x=1&x=2&%zz=1&from", true, 200, "application/json", "", "[]"},
		{"GET", "/api/cpu/history?from=%FF", true, 400, "application/json", "", `{"error":"Invalid 'from' date format. Use YYYY-MM-DDTHH:MM:SSZ"}`},
		{"GET", "/api/cpu/history?bucket_ms=+5", true, 400, "application/json", "", `{"error":"Invalid 'bucket_ms'. Use a positive integer"}`},
		{"GET", "/api/cpu/history?bucket_ms=%2B5", true, 200, "application/json", "", "[]"},
		{"GET", "/api/container/%FF/cpu/history?from=a&from=b", true, 400, textPlain, "", "Invalid URL: Invalid UTF-8 in `containerId`"},
		{"GET", "/api/container//cpu/history", true, 200, "application/json", "", "[]"},
		{"GET", "/api/container/a%2Fb/cpu/history", true, 200, "application/json", "", "[]"},
		{"GET", "/api/app/%FF/traffic/breakdown/%FE", true, 400, textPlain, "", "Invalid URL: Invalid UTF-8 in `uuid`"},
		{"GET", "/api/app/x/traffic/breakdown/%FE", true, 400, textPlain, "", "Invalid URL: Invalid UTF-8 in `dimension`"},
		{"GET", "/api/traffic/series?range=1y&range=2", true, 400, textPlain, "", "Failed to deserialize query string: duplicate field `range`"},
		{"GET", "/api/app/x/traffic/dashboard?apps_limit=1&apps_limit=2", true, 400, textPlain, "", "Failed to deserialize query string: duplicate field `apps_limit`"},
		{"GET", "/api/traffic/overview?from=bad", true, 404, "application/json", "", `{"error":"traffic analytics not enabled"}`},
	} {
		var header http.Header
		if c.auth {
			header = bearer(testToken)
		}
		rec := do(h, c.method, c.uri, header)
		if rec.Code != c.status || rec.Header().Get("Content-Type") != c.contentType ||
			rec.Header().Get("Allow") != c.allow || rec.Body.String() != c.body {
			t.Errorf("%s %s auth=%v: got %d %q allow=%q %q; want %d %q allow=%q %q",
				c.method, c.uri, c.auth, rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Allow"),
				rec.Body.String(), c.status, c.contentType, c.allow, c.body)
		}
	}
}

func TestStartupRouterServesHealthAndVersionAndOtherwise503(t *testing.T) {
	h := StartupRouter("9.9.9")
	for _, c := range []struct {
		method, uri string
		status      int
		body        string
	}{
		{"GET", "/api/health", 200, "ok"},
		{"GET", "/api/version", 200, "9.9.9"},
		{"POST", "/api/health", 405, ""},
		{"GET", "/api/cpu/history", 503, ""},
		{"POST", "/api/cpu/history", 503, ""},
	} {
		rec := do(h, c.method, c.uri, nil)
		if rec.Code != c.status || rec.Body.String() != c.body {
			t.Errorf("%s %s: %d %q, want %d %q", c.method, c.uri, rec.Code, rec.Body.String(), c.status, c.body)
		}
	}
}
