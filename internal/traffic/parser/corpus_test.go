package parser

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"testing"
)

// goldenEvent mirrors the JSON the Rust oracle (testdata/rustoracle, bin
// parse) writes for a RequestEvent.
type goldenEvent struct {
	TsMs           int64   `json:"ts_ms"`
	App            string  `json:"app"`
	Host           string  `json:"host"`
	Method         string  `json:"method"`
	Path           string  `json:"path"`
	Status         uint16  `json:"status"`
	BytesIn        uint64  `json:"bytes_in"`
	BytesOut       uint64  `json:"bytes_out"`
	DurationMsBits uint64  `json:"duration_ms_bits"`
	Protocol       string  `json:"protocol"`
	Scheme         string  `json:"scheme"`
	TLSVersion     *string `json:"tls_version"`
	ClientIP       *string `json:"client_ip"`
	ForwardedIP    *string `json:"forwarded_ip"`
	UserAgent      *string `json:"user_agent"`
	Referer        *string `json:"referer"`
	CFConnectingIP *string `json:"cf_connecting_ip"`
	CFCountry      *string `json:"cf_country"`
	CFCacheStatus  *string `json:"cf_cache_status"`
	CFVerifiedBot  *string `json:"cf_verified_bot"`
}

type goldenLine struct {
	Detect  *string      `json:"detect"`
	Traefik *goldenEvent `json:"traefik"`
	Caddy   *goldenEvent `json:"caddy"`
	Auto    *goldenEvent `json:"auto"`
}

func golden(ev RequestEvent, ok bool) *goldenEvent {
	if !ok {
		return nil
	}
	return &goldenEvent{
		ev.TsMs, ev.App, ev.Host, ev.Method, ev.Path, ev.Status, ev.BytesIn, ev.BytesOut,
		math.Float64bits(ev.DurationMs), ev.Protocol, ev.Scheme, ev.TLSVersion, ev.ClientIP, ev.ForwardedIP,
		ev.UserAgent, ev.Referer, ev.CFConnectingIP, ev.CFCountry, ev.CFCacheStatus, ev.CFVerifiedBot,
	}
}

func gunzip(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestRustCorpusParity runs every corpus line through Detect and ParseLine
// and compares with what the Rust parser produced for the same bytes.
// Regenerate the corpus with testdata/gen_corpus.py and the Rust results
// with internal/traffic/testdata/rustoracle/gen.sh.
func TestRustCorpusParity(t *testing.T) {
	lines := bytes.Split(gunzip(t, "testdata/corpus.txt.gz"), []byte("\n"))
	lines = lines[:len(lines)-1]
	want := bufio.NewScanner(bytes.NewReader(gunzip(t, "testdata/corpus.rust.jsonl.gz")))
	want.Buffer(nil, 1<<20)
	for n, line := range lines {
		if !want.Scan() {
			t.Fatalf("golden file ends at line %d of %d", n, len(lines))
		}
		if hexLine, ok := bytes.CutPrefix(line, []byte("hex:")); ok {
			var err error
			if line, err = hex.DecodeString(string(hexLine)); err != nil {
				t.Fatal(err)
			}
		}
		var exp goldenLine
		if err := json.Unmarshal(want.Bytes(), &exp); err != nil {
			t.Fatalf("line %d: %v", n+1, err)
		}
		var got goldenLine
		if p, ok := Detect(line); ok {
			s := p.String()
			got.Detect = &s
		}
		got.Traefik = golden(ParseLine(Traefik, line))
		got.Caddy = golden(ParseLine(Caddy, line))
		got.Auto = golden(ParseLine(Auto, line))
		if !reflect.DeepEqual(got, exp) {
			g, _ := json.Marshal(got)
			t.Errorf("line %d %q:\n got %s\nwant %s", n+1, line, g, want.Bytes())
		}
	}
	if want.Scan() {
		t.Fatal("golden file has more lines than the corpus")
	}
}
