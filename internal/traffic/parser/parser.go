package parser

import "strconv"

// ProxyType selects the access-log format.
type ProxyType int

const (
	Traefik ProxyType = iota
	Caddy
	// Auto detects the format of each line.
	Auto
)

func (p ProxyType) String() string {
	switch p {
	case Traefik:
		return "Traefik"
	case Caddy:
		return "Caddy"
	case Auto:
		return "Auto"
	}
	return "ProxyType(" + strconv.Itoa(int(p)) + ")"
}

// Detect reports which proxy wrote line: Traefik when the top-level object has
// a RouterName or RequestMethod key, Caddy when its request member is an
// object with a uri key. It fails on malformed JSON or any other shape.
func Detect(line []byte) (ProxyType, bool) {
	d := decoder{b: line}
	s, ok := d.document()
	switch {
	case !ok || !s.object:
		return 0, false
	case s.traefikKey:
		return Traefik, true
	case s.caddyReq:
		return Caddy, true
	}
	return 0, false
}

// ParseLine parses line in the proxy's format. Auto parses only lines Detect
// recognizes.
func ParseLine(proxy ProxyType, line []byte) (RequestEvent, bool) {
	if proxy == Auto {
		var ok bool
		if proxy, ok = Detect(line); !ok {
			return RequestEvent{}, false
		}
	}
	switch proxy {
	case Traefik:
		return ParseTraefik(line)
	case Caddy:
		return ParseCaddy(line)
	}
	return RequestEvent{}, false
}

func stripQuery(uri []byte) []byte {
	path, _, _ := cutByte(uri, '?')
	return path
}

// ParseAppUUID extracts the Coolify app UUID from a Traefik router name:
// "https-0-jc4wsgs@docker" -> "jc4wsgs", "http-12-abc-def@docker" -> "abc-def".
// It fails for names without the scheme-index-uuid shape, such as Traefik's
// own "api@internal".
func ParseAppUUID(routerName string) (string, bool) {
	return parseAppUUID(routerName)
}

func parseAppUUID[S ~string | ~[]byte](routerName S) (S, bool) {
	name, _, _ := cutByte(routerName, '@')
	scheme, rest, ok := cutByte(name, '-')
	if !ok || string(scheme) != "http" && string(scheme) != "https" {
		return rest[:0], false
	}
	_, uuid, ok := cutByte(rest, '-')
	return uuid, ok && len(uuid) > 0
}

func cutByte[S ~string | ~[]byte](s S, sep byte) (before, after S, found bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			return s[:i], s[i+1:], true
		}
	}
	return s, s[len(s):], false
}

// intern returns a shared string for common short values so the hot path
// does not allocate for them.
func intern(b []byte) string {
	switch string(b) {
	case "GET":
		return "GET"
	case "POST":
		return "POST"
	case "HEAD":
		return "HEAD"
	case "PUT":
		return "PUT"
	case "DELETE":
		return "DELETE"
	case "OPTIONS":
		return "OPTIONS"
	case "PATCH":
		return "PATCH"
	case "HTTP/1.0":
		return "HTTP/1.0"
	case "HTTP/1.1":
		return "HTTP/1.1"
	case "HTTP/2.0":
		return "HTTP/2.0"
	case "HTTP/3.0":
		return "HTTP/3.0"
	case "http":
		return "http"
	case "https":
		return "https"
	}
	return string(b)
}
