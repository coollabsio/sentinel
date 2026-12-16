package ingress

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const testHash = "$2y$10$abcdefghijklmnopqrstuuVwXyZ0123456789./ABCDEFGHIJKLMN"

func testOptions() routeOptions {
	return routeOptions{
		basicAuthUsername:     "admin",
		basicAuthPasswordHash: testHash,
		allowedIPs:            []string{"203.0.113.0/24", "2001:db8::/32", "198.51.100.7"},
		requestHeaders:        []header{{name: "X-Team", value: "a b"}},
		responseHeaders:       []header{{name: "Strict-Transport-Security", value: "max-age=31536000"}},
		compress:              true,
	}
}

func TestAcceptsValidOptionsAndRoundTripsTheStoredForm(t *testing.T) {
	if len(testHash) != 60 {
		t.Fatal("hash length")
	}
	options := testOptions()
	if err := options.validate(); err != nil {
		t.Fatal(err)
	}
	parsed, err := parseStoredOptions(options.stored())
	if err != nil || !parsed.equal(options) {
		t.Fatalf("%+v %v", parsed, err)
	}
	if want := `{"basic_auth_username":"admin","basic_auth_password_hash":"` + testHash + `","allowed_ips":["203.0.113.0/24","2001:db8::/32","198.51.100.7"],"request_headers":[{"name":"X-Team","value":"a b"}],"response_headers":[{"name":"Strict-Transport-Security","value":"max-age=31536000"}],"compress":true}`; options.stored() != want {
		t.Fatalf("stored %s", options.stored())
	}
	if (routeOptions{}).stored() != "" {
		t.Fatal("empty options store as empty text")
	}
	if parsed, err := parseStoredOptions(""); err != nil || !parsed.isEmpty() {
		t.Fatalf("%+v %v", parsed, err)
	}
}

func TestRejectsInvalidBasicAuth(t *testing.T) {
	for _, c := range [][2]string{
		{"admin", ""},
		{"", testHash},
		{"ad:min", testHash},
		{strings.Repeat("a", 65), testHash},
		{"admin", "plain-password"},
		{"admin", strings.Replace(testHash, "$10$", "$04$", 1)},
		{"admin", strings.Replace(testHash, "$10$", "$13$", 1)},
		{"admin", strings.Replace(testHash, "$2y$", "$argon2id$", 1)},
		{"admin", testHash[:59] + `"`},
	} {
		options := routeOptions{basicAuthUsername: c[0], basicAuthPasswordHash: c[1]}
		if options.validate() == nil {
			t.Errorf("%s %s must fail", c[0], c[1])
		}
	}
}

func TestRejectsInvalidIpRanges(t *testing.T) {
	for _, r := range []string{
		"10.0.0.1/8", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/+8", "010.0.0.1", "2001:DB8::/32",
		"2001:db8::1/32", "example.com", "10.0.0.0/8 ", "fe80::1%eth0",
	} {
		if (routeOptions{allowedIPs: []string{r}}).validate() == nil {
			t.Errorf("%s must fail", r)
		}
	}
	var tooMany []string
	for index := range 33 {
		tooMany = append(tooMany, fmt.Sprintf("10.0.0.%d", index))
	}
	if (routeOptions{allowedIPs: tooMany}).validate() == nil {
		t.Error("too many ranges must fail")
	}
	if (routeOptions{allowedIPs: []string{"10.0.0.1", "10.0.0.1"}}).validate() == nil {
		t.Error("a duplicate range must fail")
	}
	for _, r := range []string{"10.0.0.0/8", "0.0.0.0/0", "::ffff:1.2.3.4", "2001:db8::/32", "10.0.0.1/32"} {
		if err := (routeOptions{allowedIPs: []string{r}}).validate(); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
}

func TestRejectsForbiddenAndInvalidHeaders(t *testing.T) {
	for _, c := range [][2]string{
		{"Host", "other.example.com"},
		{"connection", "close"},
		{"Proxy-Authorization", "x"},
		{"X-Forwarded-For", "1.2.3.4"},
		{"Content-Length", "1"},
		{"X Bad", "x"},
		{"X-Ok", "{http.request.remote}"},
		{"X-Ok", "line\r\nInjected: 1"},
		{"X-Ok", strings.Repeat("a", 1025)},
	} {
		options := routeOptions{requestHeaders: []header{{name: c[0], value: c[1]}}}
		if options.validate() == nil {
			t.Errorf("%s: %s must fail", c[0], c[1])
		}
	}
	duplicate := routeOptions{responseHeaders: []header{{"X-A", "1"}, {"x-a", "2"}}}
	if duplicate.validate() == nil {
		t.Error("a duplicate header must fail")
	}
}

func TestStoredOptionsWithUnknownOrInvalidFieldsFail(t *testing.T) {
	for _, value := range []string{
		`{"compress":true,"rate_limit":5}`,
		`{"allowed_ips":["10.0.0.1/8"]}`,
		"{}",
		"not json",
		// serde rejects these too: a repeated field, null, another key case,
		// a header without its value, and trailing data.
		`{"compress":true,"compress":true}`,
		`{"compress":null}`,
		`{"Compress":true}`,
		`{"request_headers":[{"name":"X-A"}]}`,
		`{"compress":true} {}`,
	} {
		if _, err := parseStoredOptions(value); err == nil {
			t.Errorf("%s must fail", value)
		}
	}
}

func TestRendersFixedHandlersInOrder(t *testing.T) {
	handlers := decode(t, prettyJSON(testOptions().handlers(true, "remote_ip")))
	if got := handlerNames(t, handlers); !reflect.DeepEqual(got, []string{"subroute", "authentication", "headers", "headers", "encode"}) {
		t.Fatalf("handlers %v", got)
	}
	equalJSON(t, at(handlers, 0, "routes", 0, "match", 0, "not", 0, "remote_ip", "ranges"), `["203.0.113.0/24","2001:db8::/32","198.51.100.7"]`)
	equalJSON(t, at(handlers, 0, "routes", 0, "handle", 0, "status_code"), `403`)
	equalJSON(t, at(handlers, 1, "providers", "http_basic", "accounts"), `[{"username":"admin","password":"`+testHash+`"}]`)
	equalJSON(t, at(handlers, 1, "providers", "http_basic", "hash", "algorithm"), `"bcrypt"`)
	equalJSON(t, at(handlers, 3, "request", "set", "X-Team"), `["a b"]`)
	equalJSON(t, at(handlers, 3, "response"), `{"set":{"Strict-Transport-Security":["max-age=31536000"]},"deferred":true}`)
	if len((routeOptions{}).handlers(false, "remote_ip")) != 0 {
		t.Fatal("no options, no handlers")
	}
}

const testStickySecret = "0123456789abcdef0123456789abcdef"

func TestStickySessionRoundTripsTheStoredForm(t *testing.T) {
	options := routeOptions{stickyCookieName: "coolify_sticky", stickyMaxAgeSeconds: 3600, stickySecret: testStickySecret}
	if err := options.validate(); err != nil {
		t.Fatal(err)
	}
	want := `{"sticky_session_cookie_name":"coolify_sticky","sticky_session_max_age_seconds":3600,"sticky_session_secret":"` + testStickySecret + `"}`
	if options.stored() != want {
		t.Fatalf("stored %s", options.stored())
	}
	parsed, err := parseStoredOptions(want)
	if err != nil || !parsed.equal(options) {
		t.Fatalf("%+v %v", parsed, err)
	}
	withoutAge := routeOptions{stickyCookieName: "lb", stickySecret: testStickySecret}
	if parsed, err := parseStoredOptions(withoutAge.stored()); err != nil || !parsed.equal(withoutAge) {
		t.Fatalf("%s: %+v %v", withoutAge.stored(), parsed, err)
	}
	for _, value := range []string{
		`{"sticky_session_cookie_name":"lb"}`,
		`{"sticky_session_cookie_name":"lb","sticky_session_max_age_seconds":-1,"sticky_session_secret":"` + testStickySecret + `"}`,
		`{"sticky_session_cookie_name":"lb","sticky_session_max_age_seconds":1.5,"sticky_session_secret":"` + testStickySecret + `"}`,
		`{"sticky_session_cookie_name":"lb","sticky_session_max_age_seconds":"60","sticky_session_secret":"` + testStickySecret + `"}`,
		`{"sticky_session_cookie_name":"lb","sticky_session_max_age_seconds":null,"sticky_session_secret":"` + testStickySecret + `"}`,
	} {
		if _, err := parseStoredOptions(value); err == nil {
			t.Errorf("%s must fail", value)
		}
	}
}

func TestRejectsInvalidStickySessions(t *testing.T) {
	for _, c := range []routeOptions{
		{stickyCookieName: "lb"},
		{stickyCookieName: "lb", stickySecret: "short"},
		{stickyCookieName: "lb", stickySecret: strings.Repeat("a", 129)},
		{stickyCookieName: "lb", stickySecret: testStickySecret + "\t"},
		{stickyCookieName: "Lb", stickySecret: testStickySecret},
		{stickyCookieName: "1lb", stickySecret: testStickySecret},
		{stickyCookieName: "-lb", stickySecret: testStickySecret},
		{stickyCookieName: "l b", stickySecret: testStickySecret},
		{stickyCookieName: "l.b", stickySecret: testStickySecret},
		{stickyCookieName: strings.Repeat("a", 65), stickySecret: testStickySecret},
		{stickyCookieName: "lb", stickyMaxAgeSeconds: 31536001, stickySecret: testStickySecret},
		{stickySecret: testStickySecret},
		{stickyMaxAgeSeconds: 60},
	} {
		if c.validate() == nil {
			t.Errorf("%+v must fail", c)
		}
	}
	for _, c := range []routeOptions{
		{stickyCookieName: "a", stickySecret: strings.Repeat("a", 16)},
		{stickyCookieName: strings.Repeat("a", 64), stickyMaxAgeSeconds: 31536000, stickySecret: strings.Repeat("~", 128)},
		{stickyCookieName: "coolify_sticky-1", stickySecret: "a b!{}" + testStickySecret},
	} {
		if err := c.validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestMaintenanceRoundTripsTheStoredForm(t *testing.T) {
	page := "<p>{http.request.header.Cookie} \"é\"</p>\n"
	for _, c := range []struct {
		options routeOptions
		stored  string
	}{
		{routeOptions{maintenance: true}, `{"maintenance":true}`},
		{routeOptions{maintenance: true, maintenancePage: page}, `{"maintenance":true,"maintenance_page":"<p>{http.request.header.Cookie} \"é\"</p>\n"}`},
		{routeOptions{compress: true, maintenance: true}, `{"compress":true,"maintenance":true}`},
	} {
		if err := c.options.validate(); err != nil {
			t.Fatal(err)
		}
		if c.options.stored() != c.stored {
			t.Fatalf("stored %s", c.options.stored())
		}
		if parsed, err := parseStoredOptions(c.stored); err != nil || !parsed.equal(c.options) {
			t.Fatalf("%s: %+v %v", c.stored, parsed, err)
		}
	}
	for _, value := range []string{
		`{"maintenance":null}`,
		`{"maintenance":"true"}`,
		`{"maintenance":1}`,
		`{"maintenance_page":"<p>x</p>"}`,
		`{"maintenance":false,"maintenance_page":"<p>x</p>"}`,
		`{"maintenance":true,"maintenance_page":null}`,
	} {
		if _, err := parseStoredOptions(value); err == nil {
			t.Errorf("%s must fail", value)
		}
	}
}

func TestValidatesTheMaintenancePage(t *testing.T) {
	for _, c := range []routeOptions{
		{maintenancePage: "<p>x</p>"},
		{maintenance: true, maintenancePage: strings.Repeat("a", 262145)},
		{maintenance: true, maintenancePage: "<p>\xff</p>"},
	} {
		if c.validate() == nil {
			t.Errorf("%.40q must fail", c.maintenancePage)
		}
	}
	for _, c := range []routeOptions{
		{maintenance: true},
		{maintenance: true, maintenancePage: strings.Repeat("a", 262144)},
		{maintenance: true, maintenancePage: strings.Repeat("é", 131072)},
	} {
		if err := c.validate(); err != nil {
			t.Errorf("%.40q: %v", c.maintenancePage, err)
		}
	}
}

// Caddy's replacer drops the backslash before an escaped brace and keeps
// every other byte, so the escaped page is the page with a backslash before
// each brace.
func TestEscapesEveryPlaceholderBraceOfTheMaintenancePage(t *testing.T) {
	for page, want := range map[string]string{
		"{http.request.header.Cookie}": `\{http.request.header.Cookie\}`,
		`a\{b}`:                        `a\\{b\}`,
		"}{":                           `\}\{`,
		"no braces":                    "no braces",
	} {
		if got := escapePlaceholders(page); got != want {
			t.Errorf("%q: %q, want %q", page, got, want)
		}
	}
	body := routeOptions{maintenance: true, maintenancePage: "{env.HOME}"}.maintenanceResponse()["body"]
	if body != `\{env.HOME\}` {
		t.Fatalf("body %q", body)
	}
}
