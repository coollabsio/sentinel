package traffic

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic/geoip"
	"github.com/coollabsio/sentinel/internal/traffic/parser"
	"github.com/coollabsio/sentinel/internal/traffic/sketches"
)

// pipelineGeo is the oracle's fixed fake GeoIP, keyed on the last address
// byte of the unmapped address.
type pipelineGeo struct{}

func (pipelineGeo) Locate(ip netip.Addr) (geoip.Location, bool) {
	b := ip.Unmap().AsSlice()
	switch b[len(b)-1] % 5 {
	case 0:
		return berlin(), true
	case 1:
		return geoip.Location{Country: sp("FR"), City: sp("Paris"), Lat: fp(48.8566), Lon: fp(2.3522)}, true
	case 2:
		return geoip.Location{Country: sp("US")}, true
	case 3:
		return geoip.Location{}, false
	default:
		return geoip.Location{Country: sp("XX"), Subdivision: sp("A|B"), City: sp("C|D"), Lat: fp(91), Lon: fp(0)}, true
	}
}

func (pipelineGeo) Generation() uint64 { return 1 }

func bitsOf(f float64) string { return fmt.Sprintf("%016x", math.Float64bits(f)) }

func optStr(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func digestJSON(b []byte) any {
	d := must(sketches.DecodeLatency(b))
	return []any{hex.EncodeToString(b), bitsOf(d.Quantile(0.5)), bitsOf(d.Quantile(0.95)), bitsOf(d.Quantile(0.99))}
}

func statsJSON(rows []store.StatsRow) []any {
	out := []any{}
	for _, r := range rows {
		out = append(out, []any{r.Bucket, r.App, r.Host, r.Requests, r.BytesIn, r.BytesOut,
			r.S2xx, r.S3xx, r.S4xx, r.S5xx, digestJSON(r.LatencyTDigest),
			hex.EncodeToString(r.UniquesHLL), must(sketches.DecodeUniques(r.UniquesHLL)).Count()})
	}
	return out
}

func pathsJSON(rows []store.PathRow) []any {
	out := []any{}
	for _, r := range rows {
		out = append(out, []any{r.Bucket, r.App, r.Path, r.Requests, r.BytesOut, r.S4xx, r.S5xx, digestJSON(r.LatencyTDigest)})
	}
	return out
}

func breakdownJSON(rows []store.BreakdownRow) []any {
	out := []any{}
	for _, r := range rows {
		out = append(out, []any{r.Bucket, r.App, r.Dimension, r.Value, r.Requests, r.BytesOut})
	}
	return out
}

func tiersJSON(s *store.AnalyticsStore) map[string]any {
	out := map[string]any{}
	for name, tier := range map[string]store.Tier{"1m": store.TierM1, "1h": store.TierH1, "1d": store.TierD1} {
		out[name] = map[string]any{
			"stats":     statsJSON(must(s.StatsRowsBetween(tier, math.MinInt64, math.MaxInt64))),
			"paths":     pathsJSON(must(s.PathsRowsBetween(tier, math.MinInt64, math.MaxInt64))),
			"breakdown": breakdownJSON(must(s.BreakdownRowsBetween(tier, math.MinInt64, math.MaxInt64))),
		}
	}
	return out
}

// runPipeline is pipeline.rs in Go: one JSON value per parsed line, closed
// window, and compaction step.
func runPipeline(t *testing.T, input []byte, mode config.IPMode, topn int) []any {
	t.Helper()
	enricher := NewEnricher(pipelineGeo{}, 1024)
	agg := NewAggregator(topn, mode)
	s := openStore(t)
	var out []any
	var current int64
	started := false

	flush := func(bucket int64) {
		r := agg.TakeRollup(bucket)
		coords := []any{}
		for _, c := range r.CityCoords {
			coords = append(coords, []any{c.Value, bitsOf(c.Lat), bitsOf(c.Lon)})
		}
		out = append(out, map[string]any{"rollup": bucket, "stats": statsJSON(r.Stats), "paths": pathsJSON(r.Paths),
			"breakdown": breakdownJSON(r.Breakdown), "city_coords": coords})
		ok(t, s.FlushWindowWithCoords(r.Stats, r.Paths, r.Breakdown, r.CityCoords))
	}

	for _, line := range bytes.SplitAfter(input, []byte("\n")) {
		if len(line) == 0 {
			break
		}
		ev, parsed := parser.ParseLine(parser.Auto, bytes.TrimSuffix(line, []byte("\n")))
		if !parsed {
			out = append(out, nil)
			continue
		}
		bucket := BucketOf(ev.TsMs)
		if !started || bucket != current {
			if started {
				flush(current)
			}
			current, started = bucket, true
		}
		en := enricher.Enrich(&ev)
		var city any
		if en.City != nil {
			var coords any
			if c := en.City.Coords; c != nil {
				coords = []any{bitsOf(c.Lat), bitsOf(c.Lon)}
			}
			city = []any{en.City.Key, coords}
		}
		var clientIP any
		if en.ClientIP.IsValid() {
			clientIP = en.ClientIP.String()
		}
		var agent any
		if en.AgentName != "" {
			agent = en.AgentName
		}
		out = append(out, map[string]any{"ev": []any{clientIP, optStr(en.Country), city,
			en.UA.Browser, en.UA.OS, en.UA.Device, en.UA.IsBot, optStr(en.Cache), en.Bot, agent}})
		agg.Record(&ev, &en)
	}
	flush(current)

	n1 := must(Compact1mTo1h(s, current+2*hourMS, topn))
	out = append(out, map[string]any{"compact_1m_1h": n1, "tiers": tiersJSON(s)})
	n2 := must(Compact1hTo1d(s, current+3*dayMS, topn))
	out = append(out, map[string]any{"compact_1h_1d": n2, "tiers": tiersJSON(s)})

	var allowed []any
	for _, v := range []string{"203.0.113.0/24", "2001:db8:1::/48", "__other__", "203.0.113.7", "203.0.113.0",
		"203.0.113.7/24", "203.0.113.0/16", "2001:db8:1:2::5", "2001:db8:1::/64", "::ffff:203.0.113.0/24",
		"not-an-ip", "2001:DB8:1::/48", "2001:db8:1:0::/48", "0.0.0.0/24", " 1.2.3.0/24", "1.2.3.0/24 ",
		"::/48", "fe80::%eth0/48", "1.2.3.0/24/24", "/24", "01.2.3.0/24"} {
		allowed = append(allowed, []any{v, IPValueAllowed(config.IPModeAnonymized, v)})
	}
	out = append(out, map[string]any{"ip_value_allowed": allowed})
	return out
}

// normalize round-trips v through JSON (numbers kept as text) and sorts the
// row arrays, which the oracle emits in serde_json string order.
func normalize(t *testing.T, raw []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	var walk func(any)
	walk = func(v any) {
		m, isMap := v.(map[string]any)
		if !isMap {
			return
		}
		for k, child := range m {
			switch k {
			case "stats", "paths", "breakdown", "city_coords":
				rows := child.([]any)
				slices.SortFunc(rows, func(a, b any) int {
					x, _ := json.Marshal(a)
					y, _ := json.Marshal(b)
					return bytes.Compare(x, y)
				})
			default:
				walk(child)
			}
		}
	}
	walk(v)
	return v
}

func readGz(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	ok(t, err)
	defer f.Close()
	zr, err := gzip.NewReader(f)
	ok(t, err)
	var buf bytes.Buffer
	_, err = buf.ReadFrom(zr)
	ok(t, err)
	return buf.Bytes()
}

// TestPipelineMatchesRustOracle runs testdata/pipeline_input.jsonl.gz through
// parse, enrich, aggregate, store and both compaction steps, and compares
// every step with the Rust crate's output (rustoracle/src/bin/pipeline.rs):
// enrich results, rollup rows with their sketch bytes (HLL tmpset sorted),
// quantile bits and unique counts, the stored tiers after each compaction,
// and IPValueAllowed.
//
// The capped cases use testdata/pipeline_capped_input.jsonl.gz, where every
// top-N group has a distinct count, so the Rust cap is deterministic; they
// cover the window cap. The recap case (see gen_pipeline_input.py) covers the
// soft cap evicting a key that comes back, and the 1m -> 1h re-cap to 200.
func TestPipelineMatchesRustOracle(t *testing.T) {
	cases := []struct {
		name, input, golden string
		mode                config.IPMode
		topn                int
	}{
		{"full", "pipeline_input", "pipeline_full", config.IPModeFull, 1000},
		{"anonymized", "pipeline_input", "pipeline_anonymized", config.IPModeAnonymized, 1000},
		{"off", "pipeline_input", "pipeline_off", config.IPModeOff, 1000},
		{"capped_topn2", "pipeline_capped_input", "pipeline_capped_topn2", config.IPModeFull, 2},
		{"capped_topn5", "pipeline_capped_input", "pipeline_capped_topn5", config.IPModeFull, 5},
		{"recap_topn5", "pipeline_recap_input", "pipeline_recap_topn5", config.IPModeFull, 5},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			want := readGz(t, "testdata/"+c.golden+".rust.jsonl.gz")
			got := runPipeline(t, readGz(t, "testdata/"+c.input+".jsonl.gz"), c.mode, c.topn)
			sc := bufio.NewScanner(bytes.NewReader(want))
			sc.Buffer(nil, 64<<20)
			i, mismatches := 0, 0
			for ; sc.Scan(); i++ {
				if i >= len(got) {
					t.Fatalf("Go produced %d values, Rust more", len(got))
				}
				g, _ := json.Marshal(got[i])
				if w := normalize(t, sc.Bytes()); !reflect.DeepEqual(normalize(t, g), w) {
					mismatches++
					if mismatches <= 3 {
						t.Errorf("value %d differs\n rust: %.600s\n   go: %.600s", i, sc.Bytes(), g)
					}
				}
			}
			ok(t, sc.Err())
			if i != len(got) {
				t.Fatalf("Rust produced %d values, Go %d", i, len(got))
			}
			if mismatches > 0 {
				t.Fatalf("%d of %d values differ", mismatches, i)
			}
			t.Logf("%d values identical", i)
		})
	}
}
