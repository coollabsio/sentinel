// Package parser turns reverse-proxy JSON access-log lines into RequestEvents.
package parser

// RequestEvent is a single HTTP request. A nil pointer field is an absent value.
type RequestEvent struct {
	// TsMs is the request start in milliseconds since the UNIX epoch.
	TsMs int64
	// App is the Coolify app UUID (Traefik, or Caddy with a coolify_app_id
	// field); otherwise the host.
	App    string
	Host   string
	Method string
	// Path is the request path without its query string.
	Path       string
	Status     uint16
	BytesIn    uint64
	BytesOut   uint64
	DurationMs float64
	Protocol   string
	Scheme     string
	// TLSVersion is the normalized version, e.g. "1.3".
	TLSVersion *string
	// ClientIP is the TCP peer (Traefik ClientHost, Caddy remote_ip).
	ClientIP *string
	// ForwardedIP is the client IP as vetted by the proxy: Traefik's logged
	// X-Forwarded-For (only logged for trusted peers) or Caddy's client_ip.
	ForwardedIP    *string
	UserAgent      *string
	Referer        *string
	CFConnectingIP *string
	CFCountry      *string
	CFCacheStatus  *string
	CFVerifiedBot  *string
}

type StatusClass int

const (
	S2xx StatusClass = iota
	S3xx
	S4xx
	S5xx
	Other
)

func ClassifyStatus(status uint16) StatusClass {
	switch {
	case status >= 200 && status <= 299:
		return S2xx
	case status >= 300 && status <= 399:
		return S3xx
	case status >= 400 && status <= 499:
		return S4xx
	case status >= 500 && status <= 599:
		return S5xx
	}
	return Other
}
