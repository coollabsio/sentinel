package ingress

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// The files in testdata/rust were written by the Rust ingress for the same
// inputs (see docs/go-port/oracles.md). The Go port must produce the same
// bytes and read what Rust wrote.

func golden(t *testing.T, name string) string {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join("testdata", "rust", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(contents)
}

func richRoutes() []storedRoute {
	r := func(hostname, path, workload string, port uint32) *controlv1.IngressRoute {
		out := route(hostname, workload, port)
		out.Path = path
		return out
	}
	protected := r("a.example.com", "", "web", 3000)
	protected.BasicAuthUsername = "ad<m>&in"
	protected.BasicAuthPasswordHash = "$2y$10$" + strings.Repeat("a", 53)
	protected.AllowedIps = []string{"203.0.113.0/24", "2001:db8::/32"}
	protected.RequestHeaders = []*controlv1.IngressHeader{{Name: "X-Z", Value: `<b>&amp;"q"`}, {Name: "X-A", Value: "1"}}
	protected.ResponseHeaders = []*controlv1.IngressHeader{{Name: "X-Frame-Options", Value: "DENY"}}
	protected.Compress = true
	protected.Noindex = true
	strip := r("a.example.com", "/api", "api", 4000)
	strip.StripPath = true
	open := r("open.example.com", "", "web", 3000)
	open.AllowHttp = true
	temp := r("temp.example.com", "", "web", 3000)
	temp.TemporaryRedirect = true
	sticky := r("sticky.example.com", "", "web", 3000)
	sticky.StickySessionCookieName = "coolify_sticky"
	sticky.StickySessionSecret = "0123456789abcdef0123456789abcdef"
	stickyAge := r("sticky-age.example.com", "", "web", 3000)
	stickyAge.StickySessionCookieName = "lb-web"
	stickyAge.StickySessionMaxAgeSeconds = 3600
	stickyAge.StickySessionSecret = "fedcba9876543210fedcba9876543210"
	// Maintenance wins over a workload without upstreams and keeps the
	// allow list, noindex, and compression.
	maintenance := r("maintenance.example.com", "", "missing", 80)
	maintenance.Maintenance = true
	maintenance.AllowedIps = []string{"203.0.113.0/24"}
	maintenance.Noindex = true
	maintenance.Compress = true
	// A custom page keeps basic auth; its braces are escaped.
	custom := r("custom.example.com", "/docs", "web", 3000)
	custom.Maintenance = true
	custom.MaintenancePage = `<p>{http.request.header.Cookie} {env.HOME} \{x} é</p>`
	custom.StripPath = true
	custom.BasicAuthUsername = "admin"
	custom.BasicAuthPasswordHash = "$2y$10$" + strings.Repeat("b", 53)
	var routes []storedRoute
	for _, route := range []*controlv1.IngressRoute{
		protected, strip, r("a.example.com", "/api/v2", "api", 4001), r("secure.example.com", "", "web", 3000), open, temp,
		{Host: "www.example.com", RedirectHost: "secure.example.com"},
		{Host: "old.example.com", RedirectHost: "plain.example.com", TemporaryRedirect: true},
		r("plain.example.com", "", "missing", 80), sticky, stickyAge, maintenance, custom,
	} {
		routes = append(routes, storedRouteOf(route))
	}
	bad := storedRouteOf(r("bad.example.com", "", "web", 3000))
	bad.options = "garbage"
	return append(routes, bad, storedRouteOf(r("b.example.com", "", "web", 1)), storedRouteOf(r("b.example.com", "", "api", 2)))
}

func richEndpoints() []liveEndpoint {
	return []liveEndpoint{
		endpoint("web", "10.240.0.3", "100.64.1.7"),
		endpoint("web", "10.240.0.2", "100.64.1.7"),
		endpoint("web", "10.240.0.2", "100.64.0.10"),
		endpoint("web", "10.240.0.4", "100.64.0.9"),
		endpoint("api", "10.240.0.2", "100.64.0.11"),
	}
}

// withPageMarkers replaces the bodies of the error pages and the escaped
// default maintenance page with their file names, so the golden files do not
// repeat the pages.
func withPageMarkers(config []byte) string {
	out := string(config)
	for file, page := range map[string]string{
		"errorpages/404.html": notFoundPage, "errorpages/503.html": unavailablePage,
		"errorpages/maintenance.html (escaped)": escapePlaceholders(maintenancePage),
	} {
		out = strings.ReplaceAll(out, string(appendString(nil, page)), string(appendString(nil, "<"+file+">")))
	}
	return out
}

func TestCaddyConfigMatchesRust(t *testing.T) {
	challenges := []challenge{
		{"secure.example.com", "tok-b", "tok-b.thumb"},
		{"plain.example.com", "tok-a", "tok-a.thumb"},
		{"secure.example.com", "tok-a", "tok-a.thumb"},
	}
	var certificates []loadedCertificate
	for _, h := range []string{"temp.example.com", "secure.example.com", "open.example.com"} {
		certificates = append(certificates, loadedCertificate{
			host:            h,
			certificateFile: "/var/lib/coolify-ingress/certs/" + h + ".crt",
			keyFile:         "/var/lib/coolify-ingress/certs/" + h + ".key",
			fingerprint:     "fp-" + h,
		})
	}
	for _, c := range []struct {
		file string
		got  string
	}{
		{"caddy_rich.json", withPageMarkers(renderCaddyConfig(richRoutes(), richEndpoints(), "10.240.0.2", challenges, certificates))},
		{"caddy_plain.json", withPageMarkers(renderCaddyConfig(richRoutes(), richEndpoints(), "10.240.0.2", nil, nil))},
		{"bootstrap.json", withPageMarkers(bootstrapConfig())},
	} {
		if os.Getenv("UPDATE_GOLDEN") == "1" {
			if err := os.WriteFile(filepath.Join("testdata", "rust", c.file), []byte(c.got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want := golden(t, c.file); c.got != want {
			t.Errorf("%s differs from Rust:\n%s", c.file, c.got)
		}
	}
	if got, want := richRoutes()[0].options, golden(t, "options_stored.txt"); got != want {
		t.Errorf("stored options %s, Rust %s", got, want)
	}
	if got, want := UnitText(), golden(t, "unit.txt"); got != want {
		t.Errorf("unit differs from Rust:\n%s", got)
	}
}

func TestIssuerSettingsMatchRust(t *testing.T) {
	root := t.TempDir()
	request := &controlv1.IngressReconcileRequest{
		Enabled:          true,
		TlsEnabled:       true,
		TlsKey:           []byte(strings.Repeat("\x01", keyLength)),
		TlsIssuer:        true,
		AcmeDirectoryUrl: "https://acme.example.com/dir?a=<b>",
		IngressPublicIps: []string{"203.0.113.5", "2001:db8::1", "::ffff:1.2.3.4"},
	}
	if err := validateTLSRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := applyTLS(root, request); err != nil {
		t.Fatal(err)
	}
	contents, _ := os.ReadFile(filepath.Join(root, issuerFile))
	if want := golden(t, "issuer.json"); string(contents) != want {
		t.Fatalf("issuer settings %s, Rust %s", contents, want)
	}
	settings, ok := readIssuer(root)
	if !ok || settings.encode() == nil || string(settings.encode()) != string(contents) {
		t.Fatalf("read back %+v %v", settings, ok)
	}
}

func TestRustSealedSecretsAndAccountsOpen(t *testing.T) {
	plain, err := open(filledKey(1), "app.example.com", golden(t, "rust_sealed.txt"))
	if err != nil || string(plain) != "rust secret" {
		t.Fatalf("%q %v", plain, err)
	}
	if _, err := open(filledKey(1), "other.example.com", golden(t, "rust_sealed.txt")); err == nil {
		t.Fatal("a sealed secret must not open for another context")
	}
	der, err := base64.RawURLEncoding.DecodeString(golden(t, "rust_account_key.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err != nil {
		t.Fatal(err)
	} else if _, ok := key.(*ecdsa.PrivateKey); !ok {
		t.Fatalf("key %T", key)
	}
	// Rust re-encodes Go's credentials byte for byte.
	roundTrip := golden(t, "credentials_roundtrip.json")
	credentials, der, err := decodeCredentials([]byte(roundTrip))
	if err != nil || len(der) == 0 || string(credentials.encode()) != roundTrip {
		t.Fatalf("credentials %s %v", credentials.encode(), err)
	}
}
