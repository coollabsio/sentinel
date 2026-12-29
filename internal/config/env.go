package config

import (
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// getenv matches Rust std::env::var: a value that is not valid UTF-8 reads as unset.
func getenv(key string) string {
	v := os.Getenv(key)
	if !utf8.ValidString(v) {
		return ""
	}
	return v
}

func nonEmpty(key string) string { return getenv(key) }

func nonEmptyOr(key, fallback string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return fallback
}

// envParser keeps the first parse error so Load reports errors in the same
// order the Rust loader did.
type envParser struct{ err error }

func (p *envParser) fail(err error) {
	if p.err == nil {
		p.err = err
	}
}

// boolean accepts the spellings Go's strconv.ParseBool accepts.
func (p *envParser) boolean(key string, fallback bool) bool {
	switch v := nonEmpty(key); v {
	case "":
		return fallback
	case "1", "t", "T", "true", "TRUE", "True":
		return true
	case "0", "f", "F", "false", "FALSE", "False":
		return false
	default:
		p.fail(&InvalidBoolError{Key: key})
		return false
	}
}

// positive parses a strictly positive integer that fits in i64.
func (p *envParser) positive(key string, fallback uint64) uint64 {
	v := nonEmpty(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		p.fail(&NotPositiveError{Key: key})
		return 0
	}
	return uint64(n)
}

// u32 parses a strictly positive integer that fits in u32.
func (p *envParser) u32(key string, fallback uint32) uint32 {
	n := p.positive(key, uint64(fallback))
	if n > 1<<32-1 {
		p.fail(&NotPositiveError{Key: key})
		return 0
	}
	return uint32(n)
}

// u32NonNeg parses an integer in [0, u32 max]; 0 is a valid "disabled" value.
func (p *envParser) u32NonNeg(key string, fallback uint32) uint32 {
	v := nonEmpty(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > 1<<32-1 {
		p.fail(&NotPositiveError{Key: key})
		return 0
	}
	return uint32(n)
}

func (p *envParser) ipMode() IPMode {
	switch nonEmpty("TRAFFIC_IP_MODE") {
	case "", "full":
		return IPModeFull
	case "anonymized":
		return IPModeAnonymized
	case "off":
		return IPModeOff
	default:
		p.fail(ErrInvalidIPMode)
		return IPModeFull
	}
}

func (p *envParser) excludedUserAgents() []string {
	raw := nonEmpty("TRAFFIC_EXCLUDE_USER_AGENTS")
	if raw == "" {
		return nil
	}
	var patterns []*string
	if err := json.Unmarshal([]byte(raw), &patterns); err != nil || patterns == nil {
		p.fail(ErrInvalidExcludedUserAgents)
		return nil
	}
	rules := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		if pattern == nil {
			p.fail(ErrInvalidExcludedUserAgents)
			return nil
		}
		if rule := strings.TrimSpace(*pattern); rule != "" {
			rules = append(rules, strings.ToLower(rule))
		}
	}
	return rules
}

// parseUint parses like Rust's unsigned FromStr, which allows one leading '+'.
func parseUint(s string, bits int) (uint64, bool) {
	s, _ = strings.CutPrefix(s, "+")
	if s == "" || s[0] == '+' || s[0] == '-' {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, bits)
	return n, err == nil
}

func trimTrailingSlashes(s string) string { return strings.TrimRight(s, "/") }

// joinPath matches Rust PathBuf::join for a relative name: no cleaning, one
// separator added unless base already ends with one.
func joinPath(base, name string) string {
	if strings.HasSuffix(base, "/") {
		return base + name
	}
	return base + "/" + name
}

// parentDir is Rust's Path::parent of joinPath(dir, name): dir without
// trailing separators and trailing "." components, keeping a root "/".
func parentDir(dir string) string {
	for {
		switch {
		case len(dir) > 1 && strings.HasSuffix(dir, "/"):
			dir = dir[:len(dir)-1]
		case strings.HasSuffix(dir, "/."):
			dir = dir[:len(dir)-1]
		default:
			return dir
		}
	}
}

// validEndpoint accepts what the Rust loader accepted: a URL that the WHATWG
// URL parser (Rust `url` crate) parses with scheme http or https, a host, and
// no username, password, query or fragment. Path bytes are never invalid in
// WHATWG, so only the scheme and authority are checked. Domain hosts go
// through the same UTS #46 processing as the url crate.
func validEndpoint(endpoint string) bool {
	s := strings.Trim(endpoint, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok || !(strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")) {
		return false
	}
	rest = strings.TrimLeft(rest, "/\\")
	authority, tail := rest, ""
	if i := strings.IndexAny(rest, "/\\?#"); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	if strings.ContainsAny(tail, "?#") {
		return false
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		if userinfo := authority[:at]; userinfo != "" && userinfo != ":" {
			return false
		}
		authority = authority[at+1:]
	}
	host, port := authority, ""
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return false
		}
		ip, err := netip.ParseAddr(authority[1:end])
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return false
		}
		host, port = "", authority[end+1:]
		if port != "" {
			p, ok := strings.CutPrefix(port, ":")
			if !ok {
				return false
			}
			port = p
		}
	} else {
		host, port, _ = strings.Cut(authority, ":")
		if !validDomain(host) {
			return false
		}
	}
	if strings.Trim(port, "0123456789") != "" {
		return false
	}
	if port != "" {
		if n, err := strconv.ParseUint(port, 10, 64); err != nil || n > 65535 {
			return false
		}
	}
	return true
}

func validDomain(host string) bool {
	_, ok := DomainToASCII(percentDecode(host))
	return ok
}

// urlIDNA is the UTS #46 profile of the Rust url crate's domain_to_ascii
// (idna 1.x with AsciiDenyList::URL, Hyphens::Allow, DnsLength::Ignore):
// nontransitional mapping, bidi and joiner rules, no hyphen, STD3 or DNS
// length checks.
var urlIDNA = idna.New(
	idna.MapForLookup(),
	idna.Transitional(false),
	idna.BidiRule(),
	idna.CheckJoiners(true),
	idna.CheckHyphens(false),
	idna.StrictDomainName(false),
	idna.VerifyDNSLength(false),
	idna.RemoveLeadingDots(false),
)

// DomainToASCII runs the WHATWG host parser on an already percent-decoded
// non-IPv6 host, as the Rust url crate does, and returns the serialized
// host: the IDNA ASCII form, or the input when it is a valid IPv4 address.
// An IPv4 host is returned in dotted decimal (0x7f.1 becomes 127.0.0.1).
func DomainToASCII(host string) (string, bool) {
	if host == "" {
		return "", false
	}
	ascii, err := urlIDNA.ToASCII(host)
	if err != nil || ascii == "" {
		return "", false
	}
	if hasEmptyPunycodeLabel(host) {
		return "", false
	}
	for i := 0; i < len(ascii); i++ {
		if c := ascii[i]; c <= 0x20 || c == 0x7f || strings.IndexByte("#%/:<>?@[\\]^|", c) >= 0 {
			return "", false
		}
	}
	if endsInNumber(ascii) {
		ip, ok := parseIPv4(ascii)
		if !ok {
			return "", false
		}
		return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}).String(), true
	}
	return ascii, true
}

// percentDecode decodes valid %XX escapes and keeps invalid ones literally.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			n, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			b.WriteByte(byte(n))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func endsInNumber(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	last := parts[len(parts)-1]
	if last != "" && strings.Trim(last, "0123456789") == "" {
		return true
	}
	_, ok := parseIPv4Number(last)
	return ok
}

// hasEmptyPunycodeLabel reports a label that maps to "xn--". x/net/idna
// encodes it as an empty label; idna 1.x rejects it. Such a label maps to
// "" while label+"a" does not map to "a" (it maps to the invalid "xn--a").
func hasEmptyPunycodeLabel(host string) bool {
	labels := strings.FieldsFunc(host, func(r rune) bool {
		return r == '.' || r == '\u3002' || r == '\uff0e' || r == '\uff61'
	})
	for _, label := range labels {
		if mapped, err := urlIDNA.ToASCII(label); err != nil || mapped != "" {
			continue
		}
		if withA, err := urlIDNA.ToASCII(label + "a"); err != nil || withA != "a" {
			return true
		}
	}
	return false
}

// parseIPv4 is the WHATWG IPv4 parser: decimal, octal and hex parts, the
// last part filling the remaining bytes.
func parseIPv4(host string) (uint32, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > 4 {
		return 0, false
	}
	var ip uint64
	for i, part := range parts {
		n, ok := parseIPv4Number(part)
		if !ok {
			return 0, false
		}
		if i < len(parts)-1 {
			if n >= 256 {
				return 0, false
			}
			ip |= n << (8 * (3 - i))
			continue
		}
		if n >= 1<<(8*(5-len(parts))) {
			return 0, false
		}
		ip |= n
	}
	return uint32(ip), true
}

// parseIPv4Number reports whether s is a WHATWG IPv4 number; a value too
// large for uint64 is still a number, returned as MaxUint64.
func parseIPv4Number(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	base := 10
	switch {
	case len(s) >= 2 && (s[:2] == "0x" || s[:2] == "0X"):
		s, base = s[2:], 16
		if s == "" {
			return 0, true
		}
	case len(s) >= 2 && s[0] == '0':
		s, base = s[1:], 8
	}
	n, err := strconv.ParseUint(s, base, 64)
	if errors.Is(err, strconv.ErrRange) {
		return math.MaxUint64, true
	}
	return n, err == nil
}
