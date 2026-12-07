package sketches

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Goldens from internal/traffic/testdata/rustoracle (bin "sketches"), which
// runs the Rust crate on the same inputs these tests build. HLL and TopN
// blobs are compared in canonical form: tmpset and map keys sorted, which is
// how Go encodes them; Rust encodes them in hash order.

var oracleQuantiles = []float64{0, 0.001, 0.01, 0.1, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99, 0.999, 1}

type latencyOut struct {
	Bytes     string
	Quantiles []string
}

type hllOut struct {
	Raw, Canon, Counted string
	CountBits           string `json:"count_bits"`
	Count               uint64
}

type oracle struct {
	Siphash []struct{ Octets, Hash string }
	Latency []struct {
		Mode string
		N    int
		Seed uint64
		latencyOut
	}
	LatencyMerges map[string]latencyOut `json:"latency_merges"`
	HLL           []struct {
		Kind string
		N    uint64
		hllOut
	}
	HLLMerges []struct {
		A, B int
		All  bool
		hllOut
	} `json:"hll_merges"`
	HLL4in6     string `json:"hll_4in6"`
	LinearCount map[string]struct {
		M      uint64
		Deltas []int64
	} `json:"linear_count"`
	TopN       []struct{ Name, Raw, Canon string }
	TopNMerges struct{ Uncapped, Cap4 string } `json:"topn_merges"`
}

var loadOracle = sync.OnceValues(func() (*oracle, error) {
	f, err := os.Open("testdata/rust_sketches.json.gz")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	var o oracle
	return &o, json.NewDecoder(zr).Decode(&o)
})

func readOracle(t *testing.T) *oracle {
	t.Helper()
	o, err := loadOracle()
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bitsHex(f float64) string { return fmt.Sprintf("%016x", math.Float64bits(f)) }

func checkBytes(t *testing.T, what string, got []byte, want string) {
	t.Helper()
	if g := hex.EncodeToString(got); g != want {
		t.Errorf("%s: bytes differ\n got %.120s…\nwant %.120s…", what, g, want)
	}
}

func checkLatency(t *testing.T, what string, d *LatencyDigest, want latencyOut) {
	t.Helper()
	checkBytes(t, what, d.ToBytes(), want.Bytes)
	for i, q := range oracleQuantiles {
		if got := bitsHex(d.Quantile(q)); got != want.Quantiles[i] {
			t.Errorf("%s: quantile(%v) bits %s, want %s", what, q, got, want.Quantiles[i])
		}
	}
}

func buildLatency(mode string, n int, seed uint64) *LatencyDigest {
	values := fixedLatencies(n, seed)
	d := &LatencyDigest{}
	switch mode {
	case "single":
		for _, v := range values {
			d.Add(v)
		}
	case "batch":
		d.Add(values...)
	case "chunks100":
		for len(values) > 0 {
			k := min(100, len(values))
			d.Add(values[:k]...)
			values = values[k:]
		}
	case "dirty":
		for _, v := range values {
			d.Add(v, math.NaN(), -v, math.Inf(1), math.Inf(-1))
		}
	default:
		panic(mode)
	}
	return d
}

func decodeLatency(t *testing.T, s string) *LatencyDigest {
	t.Helper()
	d, err := DecodeLatency(unhex(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRustOracleSiphash(t *testing.T) {
	for _, c := range readOracle(t).Siphash {
		got := fmt.Sprintf("%016x", hashIP([16]byte(unhex(t, c.Octets))))
		if got != c.Hash {
			t.Errorf("hash(%s) = %s, want %s", c.Octets, got, c.Hash)
		}
	}
}

func TestRustOracleLatency(t *testing.T) {
	o := readOracle(t)
	for _, c := range o.Latency {
		name := fmt.Sprintf("%s/%d/%d", c.Mode, c.N, c.Seed)
		checkLatency(t, name+" built", buildLatency(c.Mode, c.N, c.Seed), c.latencyOut)
		checkLatency(t, name+" decoded", decodeLatency(t, c.Bytes), c.latencyOut)
	}
}

func TestRustOracleLatencyMerges(t *testing.T) {
	o := readOracle(t)
	var decoded []*LatencyDigest
	chain := &LatencyDigest{}
	for _, c := range o.Latency {
		d := decodeLatency(t, c.Bytes)
		decoded = append(decoded, d)
		chain = MergeLatency([]*LatencyDigest{chain, d})
	}
	live := MergeLatency([]*LatencyDigest{
		buildLatency("single", 10_007, 7),
		buildLatency("single", 6, 7),
		{},
		buildLatency("batch", 300, 5),
		buildLatency("single", 255, 7),
	})
	raw, err := os.ReadFile("testdata/latency_pre_buffer_1000.hex")
	if err != nil {
		t.Fatal(err)
	}
	fixture := MergeLatency([]*LatencyDigest{
		decodeLatency(t, strings.TrimSpace(string(raw))),
		buildLatency("single", 500, 3),
	})

	m := o.LatencyMerges
	checkLatency(t, "live", live, m["live"])
	checkLatency(t, "decoded_all", MergeLatency(decoded), m["decoded_all"])
	checkLatency(t, "chain", chain, m["chain"])
	checkLatency(t, "fixture", fixture, m["fixture_plus_single_500_3"])
	if len(m) != 4 {
		t.Errorf("unchecked merges in %v", len(m))
	}
}

func oracleIP(kind string, i uint64) netip.Addr {
	var b16 [16]byte
	binary.BigEndian.PutUint64(b16[:8], 0x20010db800000000)
	binary.BigEndian.PutUint64(b16[8:], i*0x1_0000_0001)
	if kind == "v6" || kind == "mix" && i%2 == 1 {
		return netip.AddrFrom16(b16)
	}
	return v4(0x0a000000 + uint32(i))
}

// checkUniques compares u with Rust's sketch: canonical bytes, the unrounded
// count, then the rounded count and the bytes after count() mutated it.
func checkUniques(t *testing.T, what string, u *Uniques, want hllOut) {
	t.Helper()
	b := u.ToBytes()
	checkBytes(t, what, b, want.Canon)
	probe, err := DecodeUniques(b)
	if err != nil {
		t.Fatal(err)
	}
	wantBits, err := strconv.ParseUint(want.CountBits, 16, 64)
	if err != nil {
		t.Fatal(err)
	}
	if d := int64(math.Float64bits(probe.h.count()) - wantBits); d < -1 || d > 1 {
		t.Errorf("%s: unrounded count %d ulps from Rust's", what, d)
	}
	if got := u.Count(); got != want.Count {
		t.Errorf("%s: count %d, want %d", what, got, want.Count)
	}
	checkBytes(t, what+" counted", u.ToBytes(), want.Counted)
}

func decodeUniques(t *testing.T, s string) *Uniques {
	t.Helper()
	u, err := DecodeUniques(unhex(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRustOracleUniques(t *testing.T) {
	for _, c := range readOracle(t).HLL {
		name := c.Kind + "/" + strconv.FormatUint(c.N, 10)
		u := NewUniques()
		for i := range c.N {
			u.AddIP(oracleIP(c.Kind, i))
		}
		checkUniques(t, name+" built", u, c.hllOut)
		checkUniques(t, name+" decoded", decodeUniques(t, c.Raw), c.hllOut)
	}
}

func TestRustOracleUniquesMerges(t *testing.T) {
	o := readOracle(t)
	for _, c := range o.HLLMerges {
		if c.All {
			all := NewUniques()
			for _, h := range o.HLL {
				if err := all.MergeBytes(unhex(t, h.Raw)); err != nil {
					t.Fatal(err)
				}
			}
			checkUniques(t, "merge_bytes all", all, c.hllOut)
			continue
		}
		u := decodeUniques(t, o.HLL[c.A].Raw)
		u.MergeFrom(decodeUniques(t, o.HLL[c.B].Raw))
		checkUniques(t, fmt.Sprintf("merge %d<-%d", c.A, c.B), u, c.hllOut)
	}
}

func TestRustOracleUniquesIPv4Mapped(t *testing.T) {
	want := readOracle(t).HLL4in6
	for _, s := range []string{"1.2.3.4", "::ffff:1.2.3.4"} {
		u := NewUniques()
		u.AddIP(netip.MustParseAddr(s))
		checkBytes(t, s, u.ToBytes(), want)
	}
}

// TestRustOracleLinearCount checks every linear-counting estimate a
// precision-14 sketch can reach. math.Log and the C libm's log (Rust's
// f64::ln) differ by 1 ulp on some inputs, so it compares rounded counts and
// asserts that no estimate is close enough to the 11500 linear-counting
// threshold for 1 ulp to change which estimator count() picks.
func TestRustOracleLinearCount(t *testing.T) {
	ranges := map[string]func(m uint64) (lo, hi uint64){
		"normal": func(m uint64) (uint64, uint64) { return 1, m },
		"sparse": func(m uint64) (uint64, uint64) { return m - 14_000, m },
	}
	for name, want := range readOracle(t).LinearCount {
		lo, hi := ranges[name](want.M)
		var got []int64
		var prev int64
		emit := func(z uint64) {
			v := linearCount(want.M, z)
			if math.Abs(v-thresholds[hllPrecision-hllMinPrecision]) < 1e-6 {
				t.Errorf("%s: linear count %v for %d zeros sits on the threshold", name, v, z)
			}
			r := int64(math.Round(v))
			got = append(got, r-prev)
			prev = r
		}
		if name == "normal" {
			for z := lo; z <= hi; z++ {
				emit(z)
			}
		} else {
			for z := hi; z >= lo; z-- {
				emit(z)
			}
		}
		if !slices.Equal(got, want.Deltas) {
			t.Errorf("%s: rounded linear counts differ", name)
		}
	}
}

func buildTopN(name string) *TopN {
	t := &TopN{}
	switch name {
	case "simple":
		t.Add("/a", 3, 30)
		t.Add("/b", 1, 10)
		t.Add(strings.Repeat("€", 300), 2, 5)
		t.Add(strings.Repeat("a", 600), 1, 1)
		t.Add("/a", 1, 1)
		t.Add("ü/ß", 7, 70)
	case "cap":
		for i := uint64(1); i <= 20; i++ {
			t.Add("/k"+strconv.FormatUint(i, 10), i, i*10)
		}
		t.Cap(5)
	case "bounded":
		for i := range uint64(100) {
			t.AddBounded("/k"+strconv.FormatUint(i, 10), i+1, i, 3)
		}
	case "empty":
	default:
		panic(name)
	}
	return t
}

func TestRustOracleTopN(t *testing.T) {
	o := readOracle(t)
	merged := &TopN{}
	for _, c := range o.TopN {
		checkBytes(t, c.Name+" built", buildTopN(c.Name).ToBytes(), c.Canon)
		d, err := DecodeTopN(unhex(t, c.Raw))
		if err != nil {
			t.Fatal(err)
		}
		checkBytes(t, c.Name+" decoded", d.ToBytes(), c.Canon)
		merged.Merge(d)
	}
	checkBytes(t, "merged", merged.ToBytes(), o.TopNMerges.Uncapped)
	merged.Cap(4)
	checkBytes(t, "merged cap 4", merged.ToBytes(), o.TopNMerges.Cap4)
}

func TestRustOracleDecodeKeepsTrailingBytesAndRejectsTruncation(t *testing.T) {
	o := readOracle(t)
	blobs := map[string][]byte{
		"latency": unhex(t, o.Latency[len(o.Latency)-1].Bytes),
		"uniques": unhex(t, o.HLL[6].Raw),
		"topn":    unhex(t, o.TopN[0].Raw),
	}
	decode := map[string]func([]byte) error{
		"latency": func(b []byte) error { _, err := DecodeLatency(b); return err },
		"uniques": func(b []byte) error { _, err := DecodeUniques(b); return err },
		"topn":    func(b []byte) error { _, err := DecodeTopN(b); return err },
	}
	for name, b := range blobs {
		if err := decode[name](append(bytes.Clone(b), 1, 2, 3)); err != nil {
			t.Errorf("%s with trailing bytes: %v", name, err)
		}
		for _, n := range []int{0, 1, len(b) / 2, len(b) - 1} {
			err := decode[name](b[:n])
			if err == nil || !strings.HasPrefix(err.Error(), "codec: ") {
				t.Errorf("%s truncated to %d: %v", name, n, err)
			}
		}
	}
}
