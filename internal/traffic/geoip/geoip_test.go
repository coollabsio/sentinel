package geoip

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
)

func defaultSettings() config.TrafficSettings { return config.LoadForTest().Traffic }

func ptr[T any](v T) *T { return &v }

func gzStream(t *testing.T, r io.Reader) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := io.Copy(zw, r); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gz(t *testing.T, b []byte) []byte { return gzStream(t, bytes.NewReader(b)) }

type member struct {
	name string
	size int64
	data io.Reader
}

// targz builds a .tar.gz from members, in order.
func targz(t *testing.T, members ...member) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, m := range members {
		if err := tw.WriteHeader(&tar.Header{Name: m.name, Size: m.size, Mode: 0o644, Typeflag: tar.TypeReg, Format: tar.FormatGNU}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(tw, m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func bytesMember(name string, b []byte) member {
	return member{name: name, size: int64(len(b)), data: bytes.NewReader(b)}
}

func zeroes(n int64) io.Reader { return io.LimitReader(repeatReader(0), n) }

type repeatReader byte

func (r repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

type countingWriter struct{ n int64 }

func (w *countingWriter) Write(p []byte) (int, error) {
	w.n += int64(len(p))
	return len(p), nil
}

func kindOf(err error) (Kind, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind, true
	}
	return 0, false
}

func requireKind(t *testing.T, err error, want Kind) {
	t.Helper()
	if got, ok := kindOf(err); !ok || got != want {
		t.Fatalf("want kind %v, got %v", want, err)
	}
}

func TestRedactUrlMasksAMaxmindLicenseKey(t *testing.T) {
	url := MaxmindURL("SUPERSECRET", "GeoLite2-Country")
	redacted := RedactURL(url)
	if strings.Contains(redacted, "SUPERSECRET") {
		t.Fatalf("the credential leaked: %s", redacted)
	}
	if want := "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country&license_key=REDACTED&suffix=tar.gz"; redacted != want {
		t.Fatalf("got %s", redacted)
	}
	if got := RedactURL("https://example.com/db?license_key=SUPERSECRET"); got != "https://example.com/db?license_key=REDACTED" {
		t.Fatalf("got %s", got)
	}
	source := Source{URL: url, Archive: TarGz}
	if strings.Contains(source.RedactedURL(), "SUPERSECRET") {
		t.Fatal("Source leaked the credential")
	}
}

func TestRedactUrlLeavesKeylessUrlsAlone(t *testing.T) {
	for _, url := range []string{MirrorURL, DbipURL(2026, 8), "https://example.com/x.mmdb"} {
		if got := RedactURL(url); got != url {
			t.Fatalf("got %s want %s", got, url)
		}
		if allocs := testing.AllocsPerRun(10, func() { _ = RedactURL(url) }); allocs != 0 {
			t.Fatalf("a URL with no credential should not allocate: %s (%v allocs)", url, allocs)
		}
	}
}

func TestMaxmindUrlFormat(t *testing.T) {
	want := "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country&license_key=KEY&suffix=tar.gz"
	if got := MaxmindURL("KEY", "GeoLite2-Country"); got != want {
		t.Fatal(got)
	}
}

func TestDbipUrlFormat(t *testing.T) {
	if got := DbipURL(2026, 8); got != "https://download.db-ip.com/free/dbip-city-lite-2026-08.mmdb.gz" {
		t.Fatal(got)
	}
}

func TestResolveDefaultIsMirrorThenDbip(t *testing.T) {
	s := ResolveSources(defaultSettings())
	if len(s) != 3 {
		t.Fatalf("want 3 sources, got %d", len(s))
	}
	if s[0].URL != MirrorURL || s[0].Archive != Gz {
		t.Fatalf("first source %+v", s[0])
	}
	const prefix = "https://download.db-ip.com/free/dbip-city-lite-"
	if !strings.HasPrefix(s[1].URL, prefix) || !strings.HasPrefix(s[2].URL, prefix) {
		t.Fatalf("dbip sources %+v", s[1:])
	}
	if s[1].URL == s[2].URL {
		t.Fatal("previous month must differ from the current one")
	}
}

func TestDefaultSourcesAreCityDatabases(t *testing.T) {
	if got := ResolveSources(defaultSettings())[0].URL; got != "https://cdn.jsdelivr.net/npm/geolite2-city/GeoLite2-City.mmdb.gz" {
		t.Fatal(got)
	}
}

func TestResolveKeyIsMaxmindOnlyNoFallback(t *testing.T) {
	cfg := defaultSettings()
	cfg.GeoipMaxmindKey = "K"
	s := ResolveSources(cfg)
	if len(s) != 1 || s[0].Archive != TarGz {
		t.Fatalf("%+v", s)
	}
}

func TestResolveExplicitUrlNoFallback(t *testing.T) {
	cfg := defaultSettings()
	cfg.GeoipDbURL = "https://x/y.mmdb"
	s := ResolveSources(cfg)
	if len(s) != 1 || s[0].Archive != Raw {
		t.Fatalf("%+v", s)
	}
}

func TestArchiveDetection(t *testing.T) {
	for url, want := range map[string]Archive{"a.tar.gz": TarGz, "a.mmdb.gz": Gz, "a.mmdb": Raw} {
		if got := ArchiveFromURL(url); got != want {
			t.Fatalf("%s: got %v want %v", url, got, want)
		}
	}
}

func extract(b []byte, archive Archive) ([]byte, error) {
	var out bytes.Buffer
	err := extractMMDB(bytes.NewReader(b), archive, &out)
	return out.Bytes(), err
}

func writeBytes(t *testing.T, dir string, b []byte) string {
	t.Helper()
	path, err := writeFresh(dir, func(f *os.File) error {
		_, err := f.Write(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExtractGzRoundtrip(t *testing.T) {
	original := bytes.Repeat([]byte("a fake mmdb payload"), 64)
	out, err := extract(gz(t, original), Gz)
	if err != nil || !bytes.Equal(out, original) {
		t.Fatalf("%v %q", err, out)
	}
}

func TestExtractTargzFindsMmdbMember(t *testing.T) {
	payload := bytes.Repeat([]byte("nested mmdb bytes"), 32)
	archive := targz(t,
		bytesMember("GeoLite2-Country_20260801/README", []byte("hello")),
		bytesMember("GeoLite2-Country_20260801/GeoLite2-Country.mmdb", payload),
	)
	out, err := extract(archive, TarGz)
	if err != nil || !bytes.Equal(out, payload) {
		t.Fatalf("%v %q", err, out)
	}
}

func TestExtractRawIsPassthrough(t *testing.T) {
	out, err := extract([]byte("abc"), Raw)
	if err != nil || string(out) != "abc" {
		t.Fatalf("%v %q", err, out)
	}
}

func TestExtractGzRefusesADecompressionBomb(t *testing.T) {
	bomb := gzStream(t, zeroes(maxDecompressedBytes+4096))
	if int64(len(bomb)) >= maxDownloadBytes {
		t.Fatal("the fixture must pass the compressed-size check to test the decompressed one")
	}
	err := extractMMDB(bytes.NewReader(bomb), Gz, io.Discard)
	if err == nil {
		t.Fatal("a gzip bomb must be refused")
	}
	requireKind(t, err, KindDecompress)
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatal(err)
	}
}

func TestExtractGzAcceptsAPayloadExactlyAtTheLimit(t *testing.T) {
	compressed := gzStream(t, io.LimitReader(repeatReader(7), maxDecompressedBytes))
	var out countingWriter
	if err := extractMMDB(bytes.NewReader(compressed), Gz, &out); err != nil {
		t.Fatal(err)
	}
	if out.n != maxDecompressedBytes {
		t.Fatalf("got %d bytes", out.n)
	}
}

func TestExtractTargzRefusesAnOversizedMember(t *testing.T) {
	size := int64(maxDecompressedBytes + 4096)
	archive := targz(t, member{name: "x/GeoLite2-Country.mmdb", size: size, data: zeroes(size)})
	err := extractMMDB(bytes.NewReader(archive), TarGz, io.Discard)
	if err == nil {
		t.Fatal("an oversized member must be refused")
	}
	requireKind(t, err, KindDecompress)
}

func TestMagicReconcilesMismatchedSuffix(t *testing.T) {
	if out, err := extract([]byte("raw bytes"), Gz); err != nil || string(out) != "raw bytes" {
		t.Fatalf("%v %q", err, out)
	}
	if out, err := extract(gz(t, []byte("payload")), Raw); err != nil || string(out) != "payload" {
		t.Fatalf("%v %q", err, out)
	}
}

func TestWriteFreshNeverReusesAPath(t *testing.T) {
	dir := t.TempDir()
	a := writeBytes(t, dir, []byte("first"))
	b := writeBytes(t, dir, []byte("second"))
	if a == b {
		t.Fatal("path reused")
	}
	if got, _ := os.ReadFile(a); string(got) != "first" {
		t.Fatal(string(got))
	}
	if got, _ := os.ReadFile(b); string(got) != "second" {
		t.Fatal(string(got))
	}
}

func TestWriteFreshRemovesTheFileWhenTheFillFails(t *testing.T) {
	dir := t.TempDir()
	_, err := writeFresh(dir, func(f *os.File) error {
		if _, err := f.Write([]byte("partial")); err != nil {
			return err
		}
		return &Error{Kind: KindDecompress, Msg: "truncated"}
	})
	if err == nil {
		t.Fatal("want an error")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("left %v", entries)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestPruneOldKeepsTheLiveFileOnly(t *testing.T) {
	dir := t.TempDir()
	old := writeBytes(t, dir, []byte("old"))
	live := writeBytes(t, dir, []byte("live"))
	unrelated := filepath.Join(dir, "unrelated.sqlite")
	if err := os.WriteFile(unrelated, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	pruneOld(dir, live)

	if exists(old) {
		t.Fatal("previous database should be removed")
	}
	if !exists(live) {
		t.Fatal("live database must survive pruning")
	}
	if !exists(unrelated) {
		t.Fatal("unrelated file removed")
	}
}

func requireAttribution(t *testing.T, url, want string) {
	t.Helper()
	got, ok := classifyAttribution(url)
	if !ok || got != want {
		t.Fatalf("%s: got %q %v", url, got, ok)
	}
}

func TestAttributionRecognizesTheMirrorAsMaxmind(t *testing.T) {
	requireAttribution(t, MirrorURL, maxmindAttribution)
	requireAttribution(t, "https://cdn.jsdelivr.net/npm/geolite2-country@1/GeoLite2-Country.mmdb.gz", maxmindAttribution)
}

func TestAttributionRecognizesLicensedMaxmindDirect(t *testing.T) {
	requireAttribution(t, MaxmindURL("KEY", "GeoLite2-Country"), maxmindAttribution)
}

func TestAttributionRecognizesDbip(t *testing.T) {
	requireAttribution(t, DbipURL(2026, 8), dbipAttribution)
}

func TestAttributionIsNoneForAnUnrecognizedOverride(t *testing.T) {
	if got, ok := classifyAttribution("https://internal.example.com/custom.mmdb"); ok {
		t.Fatal(got)
	}
}

func newPlace(isoCode, name *string) place {
	var p place
	p.ISOCode = isoCode
	p.Names.En = name
	return p
}

func cityRecord() record {
	var r record
	r.Country = newPlace(ptr("DE"), nil)
	r.City = newPlace(nil, ptr("Berlin"))
	r.Location.Latitude = ptr(52.52)
	r.Location.Longitude = ptr(13.405)
	return r
}

func strOf(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

func floatOf(f *float64) float64 {
	if f == nil {
		return math.NaN()
	}
	return *f
}

func TestLocationFromMapsACityRecord(t *testing.T) {
	r := cityRecord()
	r.Subdivisions = append(r.Subdivisions, newPlace(ptr("BE"), ptr("Land Berlin")))
	got := locationFrom(&r)
	if strOf(got.Country) != "DE" || strOf(got.Subdivision) != "Land Berlin" || strOf(got.City) != "Berlin" ||
		floatOf(got.Lat) != 52.52 || floatOf(got.Lon) != 13.405 {
		t.Fatalf("%+v", got)
	}
}

func TestLocationFromGivesOneSubdivisionForGeoliteAndDbip(t *testing.T) {
	geolite := cityRecord()
	geolite.Subdivisions = append(geolite.Subdivisions, newPlace(ptr("BE"), ptr("Land Berlin")))
	dbip := cityRecord()
	dbip.Subdivisions = append(dbip.Subdivisions, newPlace(nil, ptr("Land Berlin")))
	if a, b := strOf(locationFrom(&geolite).Subdivision), strOf(locationFrom(&dbip).Subdivision); a != b {
		t.Fatalf("%s != %s", a, b)
	}
}

func TestLocationFromUsesTheSubdivisionCodeWhenThereIsNoName(t *testing.T) {
	r := cityRecord()
	r.Subdivisions = append(r.Subdivisions, newPlace(ptr("BE"), nil))
	if got := strOf(locationFrom(&r).Subdivision); got != "BE" {
		t.Fatal(got)
	}
}

func TestLocationFromACountryOnlyRecordHasNoCity(t *testing.T) {
	var r record
	r.Country = newPlace(ptr("DE"), nil)
	got := locationFrom(&r)
	if strOf(got.Country) != "DE" || got.Subdivision != nil || got.City != nil || got.Lat != nil || got.Lon != nil {
		t.Fatalf("%+v", got)
	}
}

func testMeta(dir, file, sourceURL string) *meta {
	return &meta{etag: ptr(`"v1"`), path: filepath.Join(dir, file), sourceURL: sourceURL}
}

var testIP = netip.MustParseAddr("89.160.20.128")

func TestAnEmptyGeoipResolvesNothing(t *testing.T) {
	geo := Empty()
	if geo.IsLoaded() {
		t.Fatal("loaded")
	}
	if _, ok := geo.Locate(testIP); ok {
		t.Fatal("resolved")
	}
	if _, ok := geo.Attribution(); ok {
		t.Fatal("attribution")
	}
}

func TestSaveMetaRedactsTheLicenseKey(t *testing.T) {
	dir := t.TempDir()
	saveMeta(dir, testMeta(dir, "geoip-1.mmdb", MaxmindURL("SECRETKEY", "GeoLite2-City")))
	saved, err := os.ReadFile(filepath.Join(dir, metaFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), "SECRETKEY") || !strings.Contains(string(saved), "geoip-1.mmdb") {
		t.Fatal(string(saved))
	}
}

// The sidecar is serde_json's compact form, so Rust and Go read each other's.
func TestSavedMetaMatchesTheRustSidecar(t *testing.T) {
	dir := t.TempDir()
	saveMeta(dir, testMeta(dir, "geoip-1.mmdb", MaxmindURL("SECRETKEY", "GeoLite2-City")))
	saved, err := os.ReadFile(filepath.Join(dir, metaFile))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"file":"geoip-1.mmdb","source":"https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-City&license_key=REDACTED&suffix=tar.gz","etag":"\"v1\"","last_modified":null}`
	if string(saved) != want {
		t.Fatalf("got  %s\nwant %s", saved, want)
	}

	rust := `{"file":"geoip-7.mmdb","source":"https://cdn.jsdelivr.net/npm/geolite2-city/GeoLite2-City.mmdb.gz","etag":null,"last_modified":"Mon, 01 Jun 2026 00:00:00 GMT"}`
	if err := os.WriteFile(filepath.Join(dir, metaFile), []byte(rust), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip-7.mmdb"), tinyMMDB(), 0o644); err != nil {
		t.Fatal(err)
	}
	geo := OpenCached(defaultSettings(), dir)
	if geo == nil {
		t.Fatal("a Rust-written cache must be reused")
	}
	m := geo.meta.Load()
	if m.etag != nil || strOf(m.lastModified) != "Mon, 01 Jun 2026 00:00:00 GMT" || m.sourceURL != MirrorURL {
		t.Fatalf("%+v", m)
	}
}

func TestOpenCachedIsNoneWithNoSidecar(t *testing.T) {
	dir := t.TempDir()
	writeBytes(t, dir, []byte("not reused"))
	if OpenCached(defaultSettings(), dir) != nil {
		t.Fatal("reused")
	}
}

func TestOpenCachedIsNoneWhenTheSourceChanged(t *testing.T) {
	dir := t.TempDir()
	path := writeBytes(t, dir, []byte("old"))
	saveMeta(dir, testMeta(dir, filepath.Base(path), "https://example.com/GeoLite2-Country.mmdb"))
	if OpenCached(defaultSettings(), dir) != nil {
		t.Fatal("reused")
	}
}

func TestOpenCachedRefusesAFileNameThatIsNotADatabase(t *testing.T) {
	dir := t.TempDir()
	for _, file := range []string{"../geoip-1.mmdb", "analytics.sqlite"} {
		saveMeta(dir, testMeta(dir, file, MirrorURL))
		if OpenCached(defaultSettings(), dir) != nil {
			t.Fatalf("%s reused", file)
		}
	}
}

func TestOpenCachedIsNoneWhenTheFileIsNotADatabase(t *testing.T) {
	dir := t.TempDir()
	path := writeBytes(t, dir, []byte("garbage"))
	saveMeta(dir, testMeta(dir, filepath.Base(path), MirrorURL))
	if OpenCached(defaultSettings(), dir) != nil {
		t.Fatal("reused")
	}
}

// requireNetwork gates the tests Rust marks #[ignore = "hits the network"].
func requireNetwork(t *testing.T) {
	if os.Getenv("SENTINEL_NETWORK_TESTS") == "" {
		t.Skip("hits the network; set SENTINEL_NETWORK_TESTS=1")
	}
}

func countDBFiles(t *testing.T, dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "geoip-") {
			n++
		}
	}
	return n
}

func TestBootstrapDownloadsAndLooksUp(t *testing.T) {
	requireNetwork(t)
	dir := t.TempDir()
	cfg := defaultSettings()
	ctx := context.Background()

	geo, err := Bootstrap(ctx, cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	location, ok := geo.Locate(testIP)
	if !ok || location.Country == nil || location.City == nil || location.Lat == nil || location.Lon == nil {
		t.Fatalf("expected a full location for a known public IP: %+v", location)
	}
	attribution, ok := geo.Attribution()
	if !ok {
		t.Fatal("the default source chain always resolves to an attributable source")
	}

	swapped, err := geo.Refresh(ctx, cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := geo.Locate(testIP); !ok {
		t.Fatal("lookup failed after refresh")
	}
	if n := countDBFiles(t, dir); n != 1 {
		t.Fatalf("%d database files, swapped=%v", n, swapped)
	}
	if exists(filepath.Join(dir, downloadFile)) {
		t.Fatal("spool file left")
	}

	cached := OpenCached(cfg, dir)
	if cached == nil {
		t.Fatal("database on disk is reused")
	}
	if _, ok := cached.Locate(testIP); !ok {
		t.Fatal("cached lookup failed")
	}
	if got, _ := cached.Attribution(); got != attribution {
		t.Fatal(got)
	}
	if swapped, err := cached.Refresh(ctx, cfg, dir); err != nil || swapped {
		t.Fatalf("want a 304, got %v %v", swapped, err)
	}
}

func TestDbipCityDatabaseResolvesACity(t *testing.T) {
	requireNetwork(t)
	dir := t.TempDir()
	cfg := defaultSettings()
	now := time.Now().UTC()
	cfg.GeoipDbURL = DbipURL(now.Year(), int(now.Month()))

	geo, err := Bootstrap(context.Background(), cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	location, ok := geo.Locate(testIP)
	if !ok || location.Country == nil || location.City == nil || location.Lat == nil || location.Lon == nil {
		t.Fatalf("%+v", location)
	}
}

// silentServer accepts TCP connections but never answers.
func silentServer(t *testing.T) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener.Addr().String()
}

func TestFetchErrorsDoNotExposeTheLicenseKey(t *testing.T) {
	source := Source{URL: fmt.Sprintf("http://%s/db?license_key=SECRETKEY", silentServer(t)), Archive: Raw}
	client := &http.Client{Timeout: 50 * time.Millisecond}
	_, err := fetch(context.Background(), client, source, t.TempDir(), nil, nil)
	if err == nil {
		t.Fatal("request must fail")
	}
	if msg := err.Error(); strings.Contains(msg, "SECRETKEY") || !strings.Contains(msg, "REDACTED") {
		t.Fatal(msg)
	}
}

func TestExtractRawRefusesAnOversizedDatabase(t *testing.T) {
	err := extractMMDB(zeroes(maxDecompressedBytes+1), Raw, io.Discard)
	if err == nil {
		t.Fatal("raw databases must obey the same limit as gzip databases")
	}
	requireKind(t, err, KindDecompress)
}

// tinyMMDBOf is a minimal valid .mmdb: one search-tree node whose records
// both mean "not found", plus the metadata the reader requires. kind (under
// 29 bytes) is the database_type.
func tinyMMDBOf(kind string) []byte {
	key := func(db []byte, key string, value ...byte) []byte {
		db = append(db, 0x40|byte(len(key)))
		db = append(db, key...)
		return append(db, value...)
	}
	db := []byte{0, 0, 1, 0, 0, 1}
	db = append(db, make([]byte, 16)...)
	db = append(db, "\xAB\xCD\xEFMaxMind.com"...)
	db = append(db, 0xE9)
	db = key(db, "binary_format_major_version", 0xA1, 2)
	db = key(db, "binary_format_minor_version", 0xA0)
	db = key(db, "build_epoch", 0x00, 0x02)
	db = key(db, "database_type", append([]byte{0x40 | byte(len(kind))}, kind...)...)
	db = key(db, "description", 0xE0)
	db = key(db, "ip_version", 0xA1, 4)
	db = key(db, "languages", 0x00, 0x04)
	db = key(db, "node_count", 0xC1, 1)
	db = key(db, "record_size", 0xA1, 24)
	return db
}

func tinyMMDB() []byte { return tinyMMDBOf("Test") }

// serveSlowly serves body as a 200 to every connection, chunk bytes at a
// time with pause after each write. It returns the base URL.
func serveSlowly(t *testing.T, body []byte, chunk int, pause time.Duration) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		listener.Close()
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				head := bufio.NewReader(conn)
				for {
					line, err := head.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body)); err != nil {
					return
				}
				for part := range slicesChunk(body, chunk) {
					if _, err := conn.Write(part); err != nil {
						return
					}
					select {
					case <-done:
						return
					case <-time.After(pause):
					}
				}
			}()
		}
	}()
	return "http://" + listener.Addr().String()
}

func slicesChunk(b []byte, n int) func(func([]byte) bool) {
	return func(yield func([]byte) bool) {
		for len(b) > 0 {
			part := b[:min(n, len(b))]
			b = b[len(part):]
			if !yield(part) {
				return
			}
		}
	}
}

func TestFetchFinishesASlowButSteadyDownload(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789"), 20)
	url := serveSlowly(t, body, 10, 50*time.Millisecond)
	source := Source{URL: url + "/db.mmdb", Archive: Raw}

	got, err := fetch(context.Background(), newClient(400*time.Millisecond), source, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatalf("a steady download must not time out: %v", err)
	}
	if got.notModified {
		t.Fatal("expected a body")
	}
	if b, _ := os.ReadFile(got.body); !bytes.Equal(b, body) {
		t.Fatalf("%q", b)
	}
}

func fetchWithin(t *testing.T, limit time.Duration, client *http.Client, source Source, dir string) error {
	t.Helper()
	result := make(chan error, 1)
	go func() {
		_, err := fetch(context.Background(), client, source, dir, nil, nil)
		result <- err
	}()
	select {
	case err := <-result:
		return err
	case <-time.After(limit):
		t.Fatal("the read timeout must end the fetch")
		return nil
	}
}

func TestFetchReportsAStalledDownloadAsTimedOut(t *testing.T) {
	url := serveSlowly(t, make([]byte, 64), 8, 30*time.Second)
	source := Source{URL: url + "/db?license_key=SECRETKEY", Archive: Raw}
	dir := t.TempDir()

	err := fetchWithin(t, 5*time.Second, newClient(200*time.Millisecond), source, dir)
	if err == nil {
		t.Fatal("a stalled download must fail")
	}
	msg := err.Error()
	if !strings.Contains(msg, "timed out") || strings.Contains(msg, "SECRETKEY") {
		t.Fatal(msg)
	}
	if exists(filepath.Join(dir, downloadFile)) {
		t.Fatal("partial body left")
	}
}

func TestFetchReportsAServerThatNeverAnswersAsTimedOut(t *testing.T) {
	source := Source{URL: fmt.Sprintf("http://%s/db.mmdb", silentServer(t)), Archive: Raw}
	err := fetchWithin(t, 5*time.Second, newClient(200*time.Millisecond), source, t.TempDir())
	if err == nil {
		t.Fatal("a silent server must fail")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatal(err)
	}
}

func TestRetryDelayDoublesUpToTheCap(t *testing.T) {
	day := 24 * time.Hour
	period := 30 * day
	for _, c := range []struct {
		failures uint32
		cap      time.Duration
		want     time.Duration
	}{
		{1, period, 15 * time.Minute},
		{2, period, 30 * time.Minute},
		{3, period, 60 * time.Minute},
		{7, period, 960 * time.Minute},
		{8, period, day},
		{math.MaxUint32, period, day},
		{5, 120 * time.Minute, 120 * time.Minute},
	} {
		if got := RetryDelay(c.failures, c.cap); got != c.want {
			t.Fatalf("RetryDelay(%d, %v) = %v, want %v", c.failures, c.cap, got, c.want)
		}
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, syscall.ENOSPC }

func TestExtractReportsAFailedWriteAsAnIoError(t *testing.T) {
	err := extractMMDB(strings.NewReader("abc"), Raw, fullDisk{})
	if err == nil {
		t.Fatal("the write must fail")
	}
	requireKind(t, err, KindIO)
}

func TestRefreshStopsTheSourceChainOnALocalError(t *testing.T) {
	dir := t.TempDir()
	// The spool file cannot be created: a directory holds its name.
	if err := os.Mkdir(filepath.Join(dir, downloadFile), 0o755); err != nil {
		t.Fatal(err)
	}
	first := serveSlowly(t, tinyMMDB(), 4096, 0)
	next, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	sources := []Source{
		{URL: first + "/a.mmdb", Archive: Raw},
		{URL: "http://" + next.Addr().String() + "/b.mmdb", Archive: Raw},
	}

	_, err = Empty().refreshFrom(context.Background(), sources, dir, newClient(time.Second))
	if err == nil {
		t.Fatal("the spool file cannot be written")
	}
	requireKind(t, err, KindIO)

	if err := next.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := next.Accept(); err == nil {
		conn.Close()
		t.Fatal("the next source must not be contacted")
	}
}

func leavePartialFiles(t *testing.T, dir string) {
	for name, content := range map[string]string{downloadFile: "partial", metaFile + ".tmp": "{"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func requireNoPartialFiles(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{downloadFile, metaFile + ".tmp"} {
		if exists(filepath.Join(dir, name)) {
			t.Fatalf("%s left", name)
		}
	}
}

func TestOpenCachedRemovesPartialFiles(t *testing.T) {
	dir := t.TempDir()
	leavePartialFiles(t, dir)
	if OpenCached(defaultSettings(), dir) != nil {
		t.Fatal("reused")
	}
	requireNoPartialFiles(t, dir)
}

func TestRefreshRemovesPartialFilesBeforeItStarts(t *testing.T) {
	dir := t.TempDir()
	leavePartialFiles(t, dir)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close() // a closed port: the source fails at once
	sources := []Source{{URL: "http://" + addr + "/db.mmdb", Archive: Raw}}

	if _, err := Empty().refreshFrom(context.Background(), sources, dir, newClient(time.Second)); err == nil {
		t.Fatal("want an error")
	}
	requireNoPartialFiles(t, dir)
}

func TestConcurrentRefreshesDoNotShareTheSpoolFile(t *testing.T) {
	short := serveSlowly(t, tinyMMDBOf("A"), 16, 20*time.Millisecond)
	long := serveSlowly(t, tinyMMDBOf(strings.Repeat("B", 28)), 16, 20*time.Millisecond)
	dir := t.TempDir()
	geo := Empty()
	client := newClient(5 * time.Second)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, url := range []string{short, long} {
		wg.Go(func() {
			_, errs[i] = geo.refreshFrom(context.Background(), []Source{{URL: url + "/db.mmdb", Archive: Raw}}, dir, client)
		})
	}
	wg.Wait()

	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if !geo.IsLoaded() {
		t.Fatal("not loaded")
	}
}

func cache(t *testing.T, dir, sourceURL string) {
	path := writeBytes(t, dir, tinyMMDB())
	saveMeta(dir, testMeta(dir, filepath.Base(path), sourceURL))
}

func TestOpenCachedReusesADatabaseFromTheSameSource(t *testing.T) {
	dir := t.TempDir()
	cache(t, dir, MirrorURL)
	geo := OpenCached(defaultSettings(), dir)
	if geo == nil || !geo.IsLoaded() {
		t.Fatal("database is reused")
	}
}

func TestOpenCachedReusesADbipDatabaseFromAnEarlierMonth(t *testing.T) {
	dir := t.TempDir()
	saved := DbipURL(time.Now().UTC().Year()-1, 6)
	cache(t, dir, saved)

	geo := OpenCached(defaultSettings(), dir)
	if geo == nil {
		t.Fatal("an earlier DB-IP month is reused")
	}
	if got, ok := geo.Attribution(); !ok || got != dbipAttribution {
		t.Fatal(got)
	}
	if got := geo.meta.Load().sourceURL; got != saved {
		t.Fatal(got)
	}
}

func TestOpenCachedDropsADbipDatabaseWhenDbipIsNotConfigured(t *testing.T) {
	dir := t.TempDir()
	cache(t, dir, DbipURL(2020, 6))
	cfg := defaultSettings()
	cfg.GeoipDbURL = "https://example.com/custom.mmdb"
	if OpenCached(cfg, dir) != nil {
		t.Fatal("reused")
	}
}

// Cancelling a refresh mid-download (Rust: dropping the future) removes the
// partial body.
func TestADroppedFetchRemovesItsPartialBody(t *testing.T) {
	url := serveSlowly(t, make([]byte, 64), 8, 30*time.Second)
	source := Source{URL: url + "/db.mmdb", Archive: Raw}
	dir := t.TempDir()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := fetch(ctx, newClient(10*time.Second), source, dir, nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the fetch must still be downloading when cancelled: %v", err)
	}
	if exists(filepath.Join(dir, downloadFile)) {
		t.Fatal("partial body left")
	}
}

func TestGenerationMovesOnWithEachDatabaseStored(t *testing.T) {
	url := serveSlowly(t, tinyMMDB(), 1024, 0)
	sources := []Source{{URL: url + "/db.mmdb", Archive: Raw}}
	dir := t.TempDir()
	geo := Empty()
	client := newClient(5 * time.Second)
	ctx := context.Background()
	if geo.Generation() != 0 {
		t.Fatal(geo.Generation())
	}

	for want := uint64(1); want <= 2; want++ {
		if _, err := geo.refreshFrom(ctx, sources, dir, client); err != nil {
			t.Fatal(err)
		}
		if geo.Generation() != want {
			t.Fatalf("got %d want %d", geo.Generation(), want)
		}
	}

	if OpenCached(defaultSettings(), dir) != nil {
		t.Fatal("the test server is not a configured source")
	}
	cache(t, dir, MirrorURL)
	cached := OpenCached(defaultSettings(), dir)
	if cached == nil || cached.Generation() != 1 {
		t.Fatal("cached generation")
	}
}
