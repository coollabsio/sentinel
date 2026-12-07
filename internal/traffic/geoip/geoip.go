// Package geoip downloads, caches and hot-swaps the GeoIP city database.
// Sources are tried in configured priority order, then decompressed,
// memory-mapped, and published through an atomic pointer for lock-free
// lookups during a refresh. The old file is removed only after the new
// mapping is live.
package geoip

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/oschwald/maxminddb-golang/v2"
)

// MirrorURL is the default database source: a GeoLite2-City mirror
// published on npm and served by the jsDelivr CDN. It needs no MaxMind account.
const MirrorURL = "https://cdn.jsdelivr.net/npm/geolite2-city/GeoLite2-City.mmdb.gz"

const dbipPrefix = "https://download.db-ip.com/"

const (
	maxmindAttribution = "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com"
	dbipAttribution    = "IP Geolocation by DB-IP (https://db-ip.com)"
)

// RetryBase is the delay before the first retry after a failed download.
const RetryBase = 15 * time.Minute

const retryMax = 24 * time.Hour

// Archive is how the bytes at a source URL are packaged.
type Archive int

const (
	// TarGz is a gzip-compressed tar with an .mmdb member (MaxMind's layout).
	TarGz Archive = iota
	// Gz is a gzip-compressed .mmdb file.
	Gz
	// Raw is a bare, uncompressed .mmdb file.
	Raw
)

// Source is one candidate database source.
type Source struct {
	URL     string
	Archive Archive
}

// RedactedURL is the source URL with any credential masked, the only form
// that may reach a log line or an error message.
func (s Source) RedactedURL() string { return RedactURL(s.URL) }

// RedactURL masks the value of a license_key query parameter. MaxmindURL
// embeds the operator's credential in the URL. Key-less URLs are returned
// unchanged.
func RedactURL(url string) string {
	const key = "license_key="
	at := strings.Index(url, key)
	if at < 0 {
		return url
	}
	start := at + len(key)
	end := len(url)
	if i := strings.IndexByte(url[start:], '&'); i >= 0 {
		end = start + i
	}
	return url[:start] + "REDACTED" + url[end:]
}

// ResolveSources builds the ordered candidate sources for cfg. Callers try
// them in order and keep the first that succeeds.
func ResolveSources(cfg config.TrafficSettings) []Source {
	if cfg.GeoipMaxmindKey != "" {
		return []Source{{URL: MaxmindURL(cfg.GeoipMaxmindKey, cfg.GeoipMaxmindEdition), Archive: TarGz}}
	}
	if cfg.GeoipDbURL != "" {
		return []Source{{URL: cfg.GeoipDbURL, Archive: ArchiveFromURL(cfg.GeoipDbURL)}}
	}
	now := time.Now().UTC()
	year, month := now.Year(), int(now.Month())
	prevYear, prevMonth := year, month-1
	if month == 1 {
		prevYear, prevMonth = year-1, 12
	}
	return []Source{
		{URL: MirrorURL, Archive: Gz},
		{URL: DbipURL(year, month), Archive: Gz},
		{URL: DbipURL(prevYear, prevMonth), Archive: Gz},
	}
}

// MaxmindURL is MaxMind's licensed download URL for edition, authenticated with key.
func MaxmindURL(key, edition string) string {
	return "https://download.maxmind.com/app/geoip_download?edition_id=" + edition + "&license_key=" + key + "&suffix=tar.gz"
}

// DbipURL is DB-IP's free city-lite download URL for a year and month.
func DbipURL(year, month int) string {
	return fmt.Sprintf("https://download.db-ip.com/free/dbip-city-lite-%04d-%02d.mmdb.gz", year, month)
}

// ArchiveFromURL guesses the packaging of url from its path suffix, ignoring
// any query or fragment.
func ArchiveFromURL(url string) Archive {
	path := url
	if i := strings.IndexAny(url, "?#"); i >= 0 {
		path = url[:i]
	}
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return TarGz
	case strings.HasSuffix(lower, ".gz"):
		return Gz
	default:
		return Raw
	}
}

// RetryDelay is the delay before the next download attempt after failures
// failures in a row: RetryBase, doubled per further failure, capped at
// min(cap, 24h).
func RetryDelay(failures uint32, cap time.Duration) time.Duration {
	d := RetryBase
	for i := uint32(1); i < failures && d < retryMax; i++ {
		d *= 2
	}
	return min(d, cap, retryMax)
}

func classifyAttribution(sourceURL string) (string, bool) {
	switch {
	case sourceURL == MirrorURL, strings.HasPrefix(sourceURL, "https://cdn.jsdelivr.net/"):
		return maxmindAttribution, true
	case strings.HasPrefix(sourceURL, "https://download.maxmind.com/"):
		return maxmindAttribution, true
	case strings.HasPrefix(sourceURL, dbipPrefix):
		return dbipAttribution, true
	default:
		return "", false
	}
}

// meta is the bookkeeping for the loaded database. It is never mutated
// after it is published.
type meta struct {
	etag         *string
	lastModified *string
	// path of the file currently mapped.
	path string
	// sourceURL is the unredacted URL; validators are only replayed against it.
	sourceURL string
}

// GeoIP is a memory-mapped GeoIP database with lock-free reads and atomic
// hot-reload.
type GeoIP struct {
	db         atomic.Pointer[maxminddb.Reader]
	generation atomic.Uint64
	meta       atomic.Pointer[meta]
	// refreshing is held for a whole refresh: every refresh spools to the
	// same download file and deletes a leftover one first.
	refreshing chan struct{}
}

// Empty is a GeoIP with no database: lookups resolve nothing until a
// Refresh succeeds.
func Empty() *GeoIP {
	return &GeoIP{refreshing: make(chan struct{}, 1)}
}

// OpenCached maps the database a previous run left in dbDir, with no network
// access. It returns nil when there is none, or when it came from a source
// the configuration no longer uses. The saved validators make the caller's
// next Refresh a 304 when nothing changed.
func OpenCached(cfg config.TrafficSettings, dbDir string) *GeoIP {
	removePartialFiles(dbDir)
	saved, err := loadMeta(dbDir)
	if err != nil {
		slog.Debug("geoip cache not used", "dir", dbDir, "error", err)
		return nil
	}
	if !isDBName(saved.File) {
		slog.Debug("geoip cache not used: bad file name", "file", saved.File)
		return nil
	}
	sources := ResolveSources(cfg)
	sourceURL, ok := cachedSourceURL(sources, saved.Source)
	if !ok {
		slog.Debug("geoip cache not used: source changed", "source", saved.Source)
		return nil
	}
	path := filepath.Join(dbDir, saved.File)
	reader, err := mapDatabase(path)
	if err != nil {
		slog.Debug("geoip cache not used: map failed", "error", err)
		return nil
	}
	slog.Info("geoip database loaded from disk", "path", path)
	pruneOld(dbDir, path)
	g := Empty()
	g.db.Store(reader)
	g.generation.Store(1)
	g.meta.Store(&meta{etag: saved.Etag, lastModified: saved.LastModified, path: path, sourceURL: sourceURL})
	return g
}

// cachedSourceURL maps a saved, redacted source back to a configured URL.
// DB-IP names a month in its URL, so an earlier month is no longer a
// candidate but is still the configured provider; its URL holds no secret.
func cachedSourceURL(sources []Source, saved string) (string, bool) {
	for _, s := range sources {
		if s.RedactedURL() == saved {
			return s.URL, true
		}
	}
	if strings.HasPrefix(saved, dbipPrefix) {
		for _, s := range sources {
			if strings.HasPrefix(s.URL, dbipPrefix) {
				return saved, true
			}
		}
	}
	return "", false
}

// IsLoaded reports whether a database is loaded.
func (g *GeoIP) IsLoaded() bool { return g.db.Load() != nil }

// Generation is 0 while nothing is loaded and moves on after each database
// stored, so enrichers can cache lookups per generation.
func (g *GeoIP) Generation() uint64 { return g.generation.Load() }

// Attribution is the attribution string required by the license of the
// source that is active now, false for none or an unrecognized source.
func (g *GeoIP) Attribution() (string, bool) {
	m := g.meta.Load()
	if m == nil {
		return "", false
	}
	return classifyAttribution(m.sourceURL)
}

// Bootstrap downloads and maps a database, trying each ResolveSources
// candidate in order. It fails only when every candidate fails.
func Bootstrap(ctx context.Context, cfg config.TrafficSettings, dbDir string) (*GeoIP, error) {
	g := Empty()
	if _, err := g.Refresh(ctx, cfg, dbDir); err != nil {
		return nil, err
	}
	return g, nil
}

// Refresh re-checks the sources and hot-swaps in a newer database; on an
// empty GeoIP this is the first load. It returns true when a new database
// was swapped in and false when the active source answered 304. It fails
// when every candidate failed, a local I/O error stopped the chain, or ctx
// ended. The live database is never disturbed unless it returns true.
// Concurrent calls run one after another.
func (g *GeoIP) Refresh(ctx context.Context, cfg config.TrafficSettings, dbDir string) (bool, error) {
	client := newClient(readTimeout)
	defer client.CloseIdleConnections()
	return g.refreshFrom(ctx, ResolveSources(cfg), dbDir, client)
}

func (g *GeoIP) refreshFrom(ctx context.Context, sources []Source, dbDir string, client *http.Client) (bool, error) {
	select {
	case g.refreshing <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { <-g.refreshing }()

	if err := os.MkdirAll(dbDir, 0o777); err != nil {
		return false, ioError(err)
	}
	removePartialFiles(dbDir)
	active := g.meta.Load()

	var lastErr error
	for _, source := range sources {
		var etag, lastModified *string
		if active != nil && active.sourceURL == source.URL {
			etag, lastModified = active.etag, active.lastModified
		}

		got, err := fetch(ctx, client, source, dbDir, etag, lastModified)
		if err == nil && got.notModified {
			slog.Debug("geoip database unchanged", "url", source.RedactedURL())
			return false, nil
		}
		var reader *maxminddb.Reader
		var path string
		if err == nil {
			reader, path, err = install(got.body, source.Archive, dbDir)
		}
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return false, ctxErr
			}
			// A full disk fails every source the same way.
			if IsIO(err) {
				return false, err
			}
			slog.Debug("geoip refresh source failed", "url", source.RedactedURL(), "error", err)
			lastErr = err
			continue
		}

		g.db.Store(reader)
		g.generation.Add(1)
		m := &meta{etag: got.etag, lastModified: got.lastModified, path: path, sourceURL: source.URL}
		saveMeta(dbDir, m)
		g.meta.Store(m)
		slog.Info("geoip database loaded", "url", source.RedactedURL(), "path", path)
		// The superseded mapping stays valid for in-flight readers: the
		// reader is unmapped only once unreachable, and unlinking a mapped
		// file does not invalidate the mapping.
		pruneOld(dbDir, path)
		return true, nil
	}
	if lastErr == nil {
		lastErr = &Error{Kind: KindGeoIP, Msg: "no geoip sources resolved from configuration"}
	}
	return false, lastErr
}

func mapDatabase(path string) (*maxminddb.Reader, error) {
	reader, err := maxminddb.Open(path)
	if err != nil {
		return nil, &Error{Kind: KindGeoIP, Msg: fmt.Sprintf("open %s: %v", path, err), Err: err}
	}
	return reader, nil
}

type record struct {
	Country      place   `maxminddb:"country"`
	Subdivisions []place `maxminddb:"subdivisions"`
	City         place   `maxminddb:"city"`
	Location     struct {
		Latitude  *float64 `maxminddb:"latitude"`
		Longitude *float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

type place struct {
	ISOCode *string `maxminddb:"iso_code"`
	Names   struct {
		En *string `maxminddb:"en"`
	} `maxminddb:"names"`
}

func locationFrom(r *record) Location {
	var subdivision *string
	if len(r.Subdivisions) > 0 {
		s := r.Subdivisions[0]
		subdivision = s.Names.En
		if subdivision == nil {
			subdivision = s.ISOCode
		}
	}
	return Location{
		Country:     r.Country.ISOCode,
		Subdivision: subdivision,
		City:        r.City.Names.En,
		Lat:         r.Location.Latitude,
		Lon:         r.Location.Longitude,
	}
}

// Locate resolves ip against the live database.
func (g *GeoIP) Locate(ip netip.Addr) (Location, bool) {
	reader := g.db.Load()
	if reader == nil {
		return Location{}, false
	}
	result := reader.Lookup(ip)
	if result.Err() != nil || !result.Found() {
		return Location{}, false
	}
	var r record
	if err := result.Decode(&r); err != nil {
		return Location{}, false
	}
	return locationFrom(&r), true
}
