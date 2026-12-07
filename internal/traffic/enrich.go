package traffic

import (
	"net/netip"
	"strings"
	"sync"

	"github.com/hashicorp/golang-lru/v2/simplelru"

	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic/geoip"
	"github.com/coollabsio/sentinel/internal/traffic/parser"
	"github.com/coollabsio/sentinel/internal/traffic/woothee"
)

// GeoLookup locates IP addresses, e.g. backed by a GeoIP database.
type GeoLookup interface {
	// Locate returns the location of ip, ok=false when unknown.
	Locate(ip netip.Addr) (geoip.Location, bool)
	// Generation changes whenever Locate may answer differently (a database
	// swap). 0 means no result may be cached, e.g. nothing is loaded yet.
	Generation() uint64
}

// NoGeo never resolves a location.
type NoGeo struct{}

func (NoGeo) Locate(netip.Addr) (geoip.Location, bool) { return geoip.Location{}, false }
func (NoGeo) Generation() uint64                       { return 0 }

// CityHit is the `city` breakdown value of a request and its coordinates.
type CityHit struct {
	Key    string
	Coords *store.LatLon
}

// CityKey builds the `city` breakdown value `CC|subdivision|City`; an
// absent subdivision stays empty and `|` inside a part becomes a space.
func CityKey(country string, subdivision *string, city string) string {
	sub := ""
	if subdivision != nil {
		sub = *subdivision
	}
	var b strings.Builder
	b.Grow(len(country) + len(sub) + len(city) + 2)
	b.WriteString(country)
	for _, part := range [2]string{sub, city} {
		b.WriteByte('|')
		b.WriteString(strings.ReplaceAll(part, "|", " "))
	}
	return b.String()
}

// cityHit is nil without a country or a non-empty city: unknown-city rows
// would only repeat the country breakdown and take top-N slots.
func cityHit(l geoip.Location) *CityHit {
	if l.Country == nil || l.City == nil || *l.City == "" {
		return nil
	}
	hit := &CityHit{Key: CityKey(*l.Country, l.Subdivision, *l.City)}
	if l.Lat != nil && l.Lon != nil {
		lat, lon := *l.Lat, *l.Lon
		if lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 {
			hit.Coords = &store.LatLon{Lat: lat, Lon: lon}
		}
	}
	return hit
}

// UaInfo is parsed User-Agent metadata.
type UaInfo struct {
	Browser string
	OS      string
	// Device is woothee's category, e.g. "pc", "smartphone", "crawler".
	Device string
	IsBot  bool
}

// knownAgents maps lowercase User-Agent tokens to canonical bot / AI-agent
// names; the first token found as a substring wins, so within an operator a
// token that is a substring of another comes after the longer one.
var knownAgents = [...]struct{ token, name string }{
	{"gptbot", "GPTBot"},
	{"oai-searchbot", "OAI-SearchBot"},
	{"chatgpt-operator", "ChatGPT-Operator"},
	{"chatgpt-user", "ChatGPT-User"},
	{"claude-code", "Claude-Code"},
	{"claude-searchbot", "Claude-SearchBot"},
	{"claude-user", "Claude-User"},
	{"claude-web", "Claude-Web"},
	{"claudebot", "ClaudeBot"},
	{"anthropic-ai", "anthropic-ai"},
	{"google-extended", "Google-Extended"},
	{"googleother", "GoogleOther"},
	{"googlebot", "Googlebot"},
	{"meta-externalagent", "Meta-ExternalAgent"},
	{"meta-externalfetcher", "Meta-ExternalFetcher"},
	{"facebookexternalhit", "facebookexternalhit"},
	{"perplexity-user", "Perplexity-User"},
	{"perplexitybot", "PerplexityBot"},
	{"mistralai-user", "MistralAI-User"},
	// No bare "grok": it would match unrelated products (Logstash Grok).
	{"grokbot", "GrokBot"},
	{"deepseekbot", "DeepSeekBot"},
	{"amazonbot", "Amazonbot"},
	{"applebot-extended", "Applebot-Extended"},
	{"applebot", "Applebot"},
	{"bytespider", "Bytespider"},
	{"tiktokspider", "TikTokSpider"},
	{"ccbot", "CCBot"},
	{"cohere-training-data-crawler", "cohere-training-data-crawler"},
	{"cohere-ai", "cohere-ai"},
	{"ai2bot-dolma", "Ai2Bot-Dolma"},
	{"ai2bot", "AI2Bot"},
	{"bigsur.ai", "bigsur.ai"},
	{"digitaloceangenai-crawler", "DigitalOceanGenAI-Crawler"},
	{"linerbot", "LinerBot"},
	{"mycentralaiscraperbot", "MyCentralAIScraperBot"},
	{"pangubot", "PanguBot"},
	{"sbintuitionsbot", "SBIntuitionsBot"},
	{"youbot", "YouBot"},
	{"diffbot", "Diffbot"},
	{"img2dataset", "img2dataset"},
	{"quillbot", "QuillBot"},
	{"duckassistbot", "DuckAssistBot"},
	{"duckduckbot", "DuckDuckBot"},
	{"bingbot", "Bingbot"},
	{"yandexbot", "YandexBot"},
}

// detectKnownAgent matches case-insensitively in ASCII only, like Rust's
// to_ascii_lowercase (strings.ToLower would also fold e.g. the Kelvin sign).
func detectKnownAgent(ua string) string {
	lower := []byte(ua)
	for i, c := range lower {
		if 'A' <= c && c <= 'Z' {
			lower[i] = c + 'a' - 'A'
		}
	}
	s := string(lower)
	for _, a := range knownAgents {
		if strings.Contains(s, a.token) {
			return a.name
		}
	}
	return ""
}

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(cidrs))
	for i, c := range cidrs {
		out[i] = netip.MustParsePrefix(c)
	}
	return out
}

// trustedCFPeers may set CF-Connecting-IP and CF-IPCountry: local proxies
// (loopback, private, unique-local, link-local, CGNAT) and the Cloudflare
// edge networks from cloudflare.com/ips-v4 and ips-v6.
var trustedCFPeers = mustPrefixes(
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
	"169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)

// trustsCFHeaders checks IPv4-mapped IPv6 peers as IPv4.
func trustsCFHeaders(peer netip.Addr) bool {
	peer = peer.Unmap()
	for _, p := range trustedCFPeers {
		if p.Contains(peer) {
			return true
		}
	}
	return false
}

// parseIP mirrors Rust's `s.trim().parse::<IpAddr>()`.
func parseIP(s string) (netip.Addr, bool) {
	return parseIPExact(strings.TrimSpace(s))
}

func parseIPPtr(s *string) (netip.Addr, bool) {
	if s == nil {
		return netip.Addr{}, false
	}
	return parseIP(*s)
}

// Enriched is the result of enriching a RequestEvent.
type Enriched struct {
	Country *string
	// City comes from the GeoIP lookup only.
	City *CityHit
	UA   UaInfo
	// ClientIP is the zero Addr when unresolved.
	ClientIP netip.Addr
	Cache    *string
	Bot      bool
	// AgentName is the canonical known-agent name, "" when none matched. A
	// match also forces Bot.
	AgentName string
}

const geoCacheCap = 4096

// geoHit is what Enrich keeps from one lookup: the country before any
// CF-IPCountry override, and the city.
type geoHit struct {
	country *string
	city    *CityHit
}

// Enricher adds geolocation, UA parsing and the resolved client IP to
// events. Cloudflare headers are trusted only from a local proxy or
// Cloudflare peer.
type Enricher struct {
	geo GeoLookup

	geoMu         sync.Mutex
	geoGeneration uint64
	geoHits       *simplelru.LRU[netip.Addr, geoHit]

	uaMu    sync.Mutex
	uaCache *simplelru.LRU[string, UaInfo]
}

// NewEnricher builds an Enricher with a UA-parse cache of uaCacheCap
// entries; 0 degrades to 1.
func NewEnricher(geo GeoLookup, uaCacheCap int) *Enricher {
	uaCacheCap = max(uaCacheCap, 1)
	geoHits, _ := simplelru.NewLRU[netip.Addr, geoHit](geoCacheCap, nil)
	uaCache, _ := simplelru.NewLRU[string, UaInfo](uaCacheCap, nil)
	return &Enricher{geo: geo, geoHits: geoHits, uaCache: uaCache}
}

// Enrich resolves the client IP (trusted CF-Connecting-IP, then the first
// proxy-vetted forwarded IP, then the peer), the country (trusted
// CF-IPCountry, then GeoIP of the client IP), the city, UA and bot flags.
func (e *Enricher) Enrich(ev *parser.RequestEvent) Enriched {
	peer, hasPeer := parseIPPtr(ev.ClientIP)
	cfTrusted := hasPeer && trustsCFHeaders(peer)

	var clientIP netip.Addr
	if ip, ok := parseIPPtr(ev.CFConnectingIP); cfTrusted && ok {
		clientIP = ip
	} else if ip, ok := firstForwarded(ev.ForwardedIP); ok {
		clientIP = ip
	} else if hasPeer {
		clientIP = peer
	}

	var geo geoHit
	if clientIP.IsValid() {
		geo = e.locateCached(clientIP)
	}
	country := geo.country
	if cfTrusted && ev.CFCountry != nil {
		c := *ev.CFCountry
		country = &c
	}

	var ua UaInfo
	agentName := ""
	if ev.UserAgent != nil {
		ua = e.parseUACached(*ev.UserAgent)
		agentName = detectKnownAgent(*ev.UserAgent)
	}

	var cache *string
	if ev.CFCacheStatus != nil {
		c := *ev.CFCacheStatus
		cache = &c
	}

	return Enriched{
		Country:   country,
		City:      geo.city,
		UA:        ua,
		ClientIP:  clientIP,
		Cache:     cache,
		Bot:       ev.CFVerifiedBot != nil || ua.IsBot || agentName != "",
		AgentName: agentName,
	}
}

func firstForwarded(xff *string) (netip.Addr, bool) {
	if xff == nil {
		return netip.Addr{}, false
	}
	first, _, _ := strings.Cut(*xff, ",")
	return parseIP(first)
}

// locateCached caches results per IP while the lookup's generation holds.
// Generation 0 is never cached, so misses before the first database load do
// not outlive it. The lookup runs outside the lock.
func (e *Enricher) locateCached(ip netip.Addr) geoHit {
	generation := e.geo.Generation()
	if generation != 0 {
		e.geoMu.Lock()
		if e.geoGeneration != generation {
			e.geoHits.Purge()
			e.geoGeneration = generation
		}
		hit, ok := e.geoHits.Get(ip)
		e.geoMu.Unlock()
		if ok {
			return hit
		}
	}

	var hit geoHit
	if loc, ok := e.geo.Locate(ip); ok {
		hit = geoHit{country: loc.Country, city: cityHit(loc)}
	}
	if generation != 0 {
		e.geoMu.Lock()
		// A newer database may have arrived during the lookup.
		if e.geoGeneration == generation {
			e.geoHits.Add(ip, hit)
		}
		e.geoMu.Unlock()
	}
	return hit
}

func (e *Enricher) parseUACached(ua string) UaInfo {
	e.uaMu.Lock()
	defer e.uaMu.Unlock()
	if hit, ok := e.uaCache.Get(ua); ok {
		return hit
	}
	var info UaInfo
	if r, ok := woothee.Parse(ua); ok {
		info = UaInfo{Browser: r.Name, OS: r.OS, Device: r.Category, IsBot: r.Category == "crawler"}
	}
	e.uaCache.Add(ua, info)
	return info
}
