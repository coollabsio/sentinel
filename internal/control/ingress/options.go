package ingress

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	maxAllowedIPs   = 32
	maxHeaders      = 16
	maxHeaderName   = 64
	maxHeaderValue  = 1024
	maxUsername     = 64
	headerNameExtra = "!#$%&'*+-.^_`|~"
	maxCookieName   = 64
	maxCookieMaxAge = 31536000
	minCookieSecret = 16
	maxCookieSecret = 128
	// maxMaintenancePage is 256 KiB.
	maxMaintenancePage = 262144
)

// forbiddenHeaders are connection, framing, proxy, and forwarding headers.
// Caddy or the proxy sets them, and a fixed value would break or spoof a
// request.
var forbiddenHeaders = []string{
	"host", "connection", "upgrade", "keep-alive", "transfer-encoding",
	"content-length", "content-encoding", "te", "trailer", "forwarded", "via",
	"x-real-ip", "alt-svc", "http2-settings",
}

var forbiddenHeaderPrefixes = []string{"proxy-", "x-forwarded-"}

var errStoredOptions = errors.New("The stored route options are invalid.")

type header struct {
	name  string
	value string
}

// routeOptions are the proxy options of one route (ingress.route_options.v1):
// basic auth, an IP allow list, request and response headers, and
// compression. Each option becomes a fixed Caddy handler; a value is only
// ever a JSON string in a fixed place. The sticky session cookie
// (ingress.sticky_sessions.v1) becomes the selection policy of the proxy.
// Maintenance (ingress.maintenance.v1) replaces the proxy with a 503 page.
type routeOptions struct {
	basicAuthUsername     string
	basicAuthPasswordHash string
	allowedIPs            []string
	requestHeaders        []header
	responseHeaders       []header
	compress              bool
	stickyCookieName      string
	stickyMaxAgeSeconds   uint32
	stickySecret          string
	maintenance           bool
	maintenancePage       string
}

func optionsOf(route *controlv1.IngressRoute) routeOptions {
	headers := func(list []*controlv1.IngressHeader) []header {
		var out []header
		for _, h := range list {
			out = append(out, header{name: h.GetName(), value: h.GetValue()})
		}
		return out
	}
	return routeOptions{
		basicAuthUsername:     route.GetBasicAuthUsername(),
		basicAuthPasswordHash: route.GetBasicAuthPasswordHash(),
		allowedIPs:            route.GetAllowedIps(),
		requestHeaders:        headers(route.GetRequestHeaders()),
		responseHeaders:       headers(route.GetResponseHeaders()),
		compress:              route.GetCompress(),
		stickyCookieName:      route.GetStickySessionCookieName(),
		stickyMaxAgeSeconds:   route.GetStickySessionMaxAgeSeconds(),
		stickySecret:          route.GetStickySessionSecret(),
		maintenance:           route.GetMaintenance(),
		maintenancePage:       route.GetMaintenancePage(),
	}
}

func (o routeOptions) isEmpty() bool {
	return o.basicAuthUsername == "" && o.basicAuthPasswordHash == "" && len(o.allowedIPs) == 0 &&
		len(o.requestHeaders) == 0 && len(o.responseHeaders) == 0 && !o.compress &&
		o.stickyCookieName == "" && o.stickyMaxAgeSeconds == 0 && o.stickySecret == "" &&
		!o.maintenance && o.maintenancePage == ""
}

func (o routeOptions) equal(other routeOptions) bool {
	return o.basicAuthUsername == other.basicAuthUsername &&
		o.basicAuthPasswordHash == other.basicAuthPasswordHash &&
		slices.Equal(o.allowedIPs, other.allowedIPs) &&
		slices.Equal(o.requestHeaders, other.requestHeaders) &&
		slices.Equal(o.responseHeaders, other.responseHeaders) &&
		o.compress == other.compress &&
		o.stickyCookieName == other.stickyCookieName &&
		o.stickyMaxAgeSeconds == other.stickyMaxAgeSeconds &&
		o.stickySecret == other.stickySecret &&
		o.maintenance == other.maintenance &&
		o.maintenancePage == other.maintenancePage
}

// stored is the form in Corrosion: empty without options, else canonical
// JSON in field order, without empty fields.
func (o routeOptions) stored() string {
	if o.isEmpty() {
		return ""
	}
	var out []byte
	field := func(name string) {
		if len(out) > 1 {
			out = append(out, ',')
		}
		out = appendString(out, name)
		out = append(out, ':')
	}
	headers := func(list []header) {
		out = append(out, '[')
		for i, h := range list {
			if i > 0 {
				out = append(out, ',')
			}
			out = append(out, `{"name":`...)
			out = appendString(out, h.name)
			out = append(out, `,"value":`...)
			out = appendString(out, h.value)
			out = append(out, '}')
		}
		out = append(out, ']')
	}
	out = append(out, '{')
	if o.basicAuthUsername != "" {
		field("basic_auth_username")
		out = appendString(out, o.basicAuthUsername)
	}
	if o.basicAuthPasswordHash != "" {
		field("basic_auth_password_hash")
		out = appendString(out, o.basicAuthPasswordHash)
	}
	if len(o.allowedIPs) > 0 {
		field("allowed_ips")
		out = append(out, '[')
		for i, ip := range o.allowedIPs {
			if i > 0 {
				out = append(out, ',')
			}
			out = appendString(out, ip)
		}
		out = append(out, ']')
	}
	if len(o.requestHeaders) > 0 {
		field("request_headers")
		headers(o.requestHeaders)
	}
	if len(o.responseHeaders) > 0 {
		field("response_headers")
		headers(o.responseHeaders)
	}
	if o.compress {
		field("compress")
		out = append(out, "true"...)
	}
	if o.stickyCookieName != "" {
		field("sticky_session_cookie_name")
		out = appendString(out, o.stickyCookieName)
	}
	if o.stickyMaxAgeSeconds > 0 {
		field("sticky_session_max_age_seconds")
		out = strconv.AppendUint(out, uint64(o.stickyMaxAgeSeconds), 10)
	}
	if o.stickySecret != "" {
		field("sticky_session_secret")
		out = appendString(out, o.stickySecret)
	}
	if o.maintenance {
		field("maintenance")
		out = append(out, "true"...)
	}
	if o.maintenancePage != "" {
		field("maintenance_page")
		out = appendString(out, o.maintenancePage)
	}
	return string(append(out, '}'))
}

// parseStoredOptions parses and validates a stored value again, so a changed
// row in Corrosion cannot render unchecked text. Like serde with
// deny_unknown_fields, an unknown, repeated or null field fails.
func parseStoredOptions(value string) (routeOptions, error) {
	if value == "" {
		return routeOptions{}, nil
	}
	var options routeOptions
	err := strictObject([]byte(value), func(key string, raw json.RawMessage) error {
		var err error
		switch key {
		case "basic_auth_username":
			options.basicAuthUsername, err = strictString(raw)
		case "basic_auth_password_hash":
			options.basicAuthPasswordHash, err = strictString(raw)
		case "allowed_ips":
			err = strictArray(raw, func(item json.RawMessage) error {
				ip, err := strictString(item)
				options.allowedIPs = append(options.allowedIPs, ip)
				return err
			})
		case "request_headers":
			options.requestHeaders, err = strictHeaders(raw)
		case "response_headers":
			options.responseHeaders, err = strictHeaders(raw)
		case "compress":
			options.compress, err = strictBool(raw)
		case "sticky_session_cookie_name":
			options.stickyCookieName, err = strictString(raw)
		case "sticky_session_max_age_seconds":
			options.stickyMaxAgeSeconds, err = strictUint32(raw)
		case "sticky_session_secret":
			options.stickySecret, err = strictString(raw)
		case "maintenance":
			options.maintenance, err = strictBool(raw)
		case "maintenance_page":
			options.maintenancePage, err = strictString(raw)
		default:
			err = errStoredOptions
		}
		return err
	})
	if err != nil || options.isEmpty() {
		return routeOptions{}, errStoredOptions
	}
	if err := options.validate(); err != nil {
		return routeOptions{}, err
	}
	return options, nil
}

func strictHeaders(raw json.RawMessage) ([]header, error) {
	var list []header
	err := strictArray(raw, func(item json.RawMessage) error {
		var h header
		var hasName, hasValue bool
		err := strictObject(item, func(key string, raw json.RawMessage) error {
			var err error
			switch key {
			case "name":
				h.name, err = strictString(raw)
				hasName = true
			case "value":
				h.value, err = strictString(raw)
				hasValue = true
			default:
				err = errStoredOptions
			}
			return err
		})
		if err == nil && !(hasName && hasValue) {
			err = errStoredOptions
		}
		list = append(list, h)
		return err
	})
	return list, err
}

// strictObject calls field for each member of the JSON object data and fails
// on a repeated key or trailing data.
func strictObject(data []byte, field func(key string, raw json.RawMessage) error) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return errStoredOptions
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return errStoredOptions
		}
		seen[key] = true
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return errStoredOptions
		}
		if err := field(key, raw); err != nil {
			return err
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return errStoredOptions
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errStoredOptions
	}
	return nil
}

func strictArray(raw json.RawMessage, item func(json.RawMessage) error) error {
	var items []json.RawMessage
	if bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &items) != nil {
		return errStoredOptions
	}
	for _, value := range items {
		if err := item(value); err != nil {
			return err
		}
	}
	return nil
}

func strictString(raw json.RawMessage) (string, error) {
	var s string
	if bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &s) != nil {
		return "", errStoredOptions
	}
	return s, nil
}

func strictBool(raw json.RawMessage) (bool, error) {
	var value bool
	if bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &value) != nil {
		return false, errStoredOptions
	}
	return value, nil
}

// strictUint32 accepts a JSON integer without a sign, fraction, or exponent.
func strictUint32(raw json.RawMessage) (uint32, error) {
	value, err := strconv.ParseUint(string(raw), 10, 32)
	if err != nil || (len(raw) > 1 && raw[0] == '0') {
		return 0, errStoredOptions
	}
	return uint32(value), nil
}

func (o routeOptions) validate() error {
	switch {
	case o.basicAuthUsername == "" && o.basicAuthPasswordHash == "":
	case o.basicAuthUsername != "" && o.basicAuthPasswordHash != "":
		if !validUsername(o.basicAuthUsername) {
			return errors.New("The basic auth username of an ingress route is invalid.")
		}
		if !validBcryptHash(o.basicAuthPasswordHash) {
			return errors.New("The basic auth password of an ingress route must be a bcrypt hash with a cost of 10 to 12.")
		}
	default:
		return errors.New("Basic auth of an ingress route needs a username and a password hash.")
	}
	if len(o.allowedIPs) > maxAllowedIPs {
		return fmt.Errorf("An ingress route allows at most %d IP addresses or ranges.", maxAllowedIPs)
	}
	ranges := map[string]bool{}
	for _, r := range o.allowedIPs {
		if !validIPRange(r) {
			return fmt.Errorf("%s is not an IP address or a CIDR range without host bits.", r)
		}
		if ranges[r] {
			return fmt.Errorf("%s is in the IP allow list more than once.", r)
		}
		ranges[r] = true
	}
	if err := validateHeaders(o.requestHeaders, "request"); err != nil {
		return err
	}
	if err := validateHeaders(o.responseHeaders, "response"); err != nil {
		return err
	}
	if err := o.validateStickySession(); err != nil {
		return err
	}
	if o.maintenancePage != "" && !o.maintenance {
		return errors.New("The maintenance page of an ingress route needs maintenance.")
	}
	if len(o.maintenancePage) > maxMaintenancePage || !utf8.ValidString(o.maintenancePage) {
		return fmt.Errorf("The maintenance page of an ingress route must be valid UTF-8 of at most %d bytes.", maxMaintenancePage)
	}
	return nil
}

func (o routeOptions) validateStickySession() error {
	if o.stickyCookieName == "" {
		if o.stickyMaxAgeSeconds != 0 || o.stickySecret != "" {
			return errors.New("The sticky session of an ingress route needs a cookie name.")
		}
		return nil
	}
	if !validCookieName(o.stickyCookieName) {
		return fmt.Errorf("The sticky session cookie name of an ingress route must have 1 to %d lowercase letters, digits, - or _, and start with a letter.", maxCookieName)
	}
	if o.stickyMaxAgeSeconds > maxCookieMaxAge {
		return fmt.Errorf("The sticky session cookie of an ingress route lasts at most %d seconds.", maxCookieMaxAge)
	}
	valid := len(o.stickySecret) >= minCookieSecret && len(o.stickySecret) <= maxCookieSecret
	for i := 0; valid && i < len(o.stickySecret); i++ {
		valid = printableASCII(o.stickySecret[i])
	}
	if !valid {
		return fmt.Errorf("The sticky session secret of an ingress route must have %d to %d printable ASCII characters.", minCookieSecret, maxCookieSecret)
	}
	return nil
}

// validCookieName accepts `^[a-z][a-z0-9_-]*$`, the rule of Coolify.
func validCookieName(name string) bool {
	if name == "" || len(name) > maxCookieName || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for i := 1; i < len(name); i++ {
		if c := name[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// selectionPolicy is the load balancing policy of the proxy: round robin, or
// with a sticky session the cookie policy of Caddy, which falls back to round
// robin for a request without a valid cookie. Caddy marks the cookie Secure
// on its own when the request came over TLS.
func (o routeOptions) selectionPolicy() obj {
	if o.stickyCookieName == "" {
		return obj{"policy": "round_robin"}
	}
	policy := obj{
		"policy":   "cookie",
		"name":     o.stickyCookieName,
		"secret":   o.stickySecret,
		"fallback": obj{"policy": "round_robin"},
	}
	if o.stickyMaxAgeSeconds > 0 {
		policy["max_age"] = fmt.Sprintf("%ds", o.stickyMaxAgeSeconds)
	}
	return policy
}

// maintenanceResponse answers with the maintenance page of the route, or the
// default page. static_response replaces known placeholders in its body
// (Caddy v2.11.7 modules/caddyhttp/staticresp.go: repl.ReplaceKnown(s.Body,
// "")), including {env.*}, {file.*} and request data, and has no option to
// turn that off. The replacer drops the backslash of an escaped brace (`\{`,
// `\}`) and replaces nothing else, so escaping every brace sends the page
// byte for byte.
func (o routeOptions) maintenanceResponse() obj {
	page := cmp.Or(o.maintenancePage, maintenancePage)
	return obj{
		"handler":     "static_response",
		"status_code": 503,
		"headers": obj{
			"Cache-Control": []any{"no-store"},
			"Content-Type":  []any{"text/html; charset=utf-8"},
			"Retry-After":   []any{"300"},
		},
		"body": escapePlaceholders(page),
	}
}

var placeholderEscaper = strings.NewReplacer("{", `\{`, "}", `\}`)

func escapePlaceholders(text string) string {
	return placeholderEscaper.Replace(text)
}

// handlers are the Caddy handlers before the proxy, in the order of decision
// 0031: IP allow list, basic auth, then the headers. noindex is a response
// header before the headers of the user. ipMatcher is "remote_ip", or
// "client_ip" when Caddy trusts forwarding proxies, so the allow list checks
// the forwarded client address.
func (o routeOptions) handlers(noindex bool, ipMatcher string) []any {
	var handlers []any
	if len(o.allowedIPs) > 0 {
		handlers = append(handlers, obj{
			"handler": "subroute",
			"routes": []any{obj{
				"match":  []any{obj{"not": []any{obj{ipMatcher: obj{"ranges": anyStrings(o.allowedIPs)}}}}},
				"handle": []any{staticResponse(403, "Forbidden\n")},
			}},
		})
	}
	if o.basicAuthUsername != "" {
		handlers = append(handlers, obj{
			"handler": "authentication",
			"providers": obj{"http_basic": obj{
				"accounts": []any{obj{
					"username": o.basicAuthUsername,
					"password": o.basicAuthPasswordHash,
				}},
				"hash":       obj{"algorithm": "bcrypt"},
				"hash_cache": obj{},
				"realm":      "restricted",
			}},
		})
	}
	if noindex {
		handlers = append(handlers, obj{
			"handler":  "headers",
			"response": obj{"set": obj{"X-Robots-Tag": []any{"noindex, nofollow"}}},
		})
	}
	if len(o.requestHeaders) > 0 || len(o.responseHeaders) > 0 {
		set := func(list []header) obj {
			out := obj{}
			for _, h := range list {
				out[h.name] = []any{h.value}
			}
			return out
		}
		handler := obj{"handler": "headers"}
		if len(o.requestHeaders) > 0 {
			handler["request"] = obj{"set": set(o.requestHeaders)}
		}
		if len(o.responseHeaders) > 0 {
			// Deferred, so a header of the workload does not win.
			handler["response"] = obj{"set": set(o.responseHeaders), "deferred": true}
		}
		handlers = append(handlers, handler)
	}
	if o.compress {
		handlers = append(handlers, obj{
			"handler":   "encode",
			"encodings": obj{"zstd": obj{}, "gzip": obj{}},
			"prefer":    []any{"zstd", "gzip"},
		})
	}
	return handlers
}

func anyStrings(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

func printableASCII(c byte) bool { return c >= 0x20 && c <= 0x7e }

func validUsername(value string) bool {
	if value == "" || len(value) > maxUsername {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !printableASCII(value[i]) || value[i] == ':' {
			return false
		}
	}
	return true
}

// validBcryptHash accepts `$2a$`, `$2b$` or `$2y$`, a cost of 10 to 12, and
// 53 characters of the bcrypt base64 alphabet.
func validBcryptHash(value string) bool {
	if len(value) != 60 || !strings.HasPrefix(value, "$2") || !strings.ContainsRune("aby", rune(value[2])) ||
		value[3] != '$' || !slices.Contains([]string{"10$", "11$", "12$"}, value[4:7]) {
		return false
	}
	for i := 7; i < len(value); i++ {
		if c := value[i]; !isASCIIAlphanumeric(c) && c != '.' && c != '/' {
			return false
		}
	}
	return true
}

func isASCIIAlphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// parseIP parses an IP address the way Rust's IpAddr does: no zone.
func parseIP(value string) (netip.Addr, bool) {
	address, err := netip.ParseAddr(value)
	return address, err == nil && address.Zone() == ""
}

func validIPRange(value string) bool {
	text, prefix, hasPrefix := strings.Cut(value, "/")
	address, ok := parseIP(text)
	// The canonical form only, so the same range has one spelling.
	if !ok || address.String() != text {
		return false
	}
	if !hasPrefix {
		return true
	}
	if prefix == "" || len(prefix) > 3 || strings.Trim(prefix, "0123456789") != "" {
		return false
	}
	bits := 0
	for i := 0; i < len(prefix); i++ {
		bits = bits*10 + int(prefix[i]-'0')
	}
	if bits > address.BitLen() {
		return false
	}
	masked, err := address.Prefix(bits)
	return err == nil && masked.Addr() == address
}

// validHeaderName accepts an HTTP token (RFC 9110).
func validHeaderName(name string) bool {
	if name == "" || len(name) > maxHeaderName {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !isASCIIAlphanumeric(name[i]) && !strings.ContainsRune(headerNameExtra, rune(name[i])) {
			return false
		}
	}
	return true
}

func forbiddenHeader(name string) bool {
	name = strings.ToLower(name)
	if slices.Contains(forbiddenHeaders, name) {
		return true
	}
	for _, prefix := range forbiddenHeaderPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func validateHeaders(list []header, label string) error {
	if len(list) > maxHeaders {
		return fmt.Errorf("An ingress route sets at most %d %s headers.", maxHeaders, label)
	}
	names := map[string]bool{}
	for _, h := range list {
		if !validHeaderName(h.name) {
			return fmt.Errorf("A %s header name of an ingress route is invalid.", label)
		}
		if forbiddenHeader(h.name) {
			return fmt.Errorf("The %s header %s cannot be set on an ingress route.", label, h.name)
		}
		lower := strings.ToLower(h.name)
		if names[lower] {
			return fmt.Errorf("The %s header %s is set more than once.", label, h.name)
		}
		names[lower] = true
		valid := len(h.value) <= maxHeaderValue
		for i := 0; valid && i < len(h.value); i++ {
			c := h.value[i]
			valid = printableASCII(c) && c != '{' && c != '}'
		}
		if !valid {
			return fmt.Errorf("The value of the %s header %s must have at most %d printable ASCII characters without { or }.", label, h.name, maxHeaderValue)
		}
	}
	return nil
}
