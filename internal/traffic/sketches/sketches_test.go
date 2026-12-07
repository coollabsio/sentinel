package sketches

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"maps"
	"math"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

func encodeCentroids(cs []centroid) []byte {
	b := appendVarint(nil, uint64(len(cs)))
	for _, c := range cs {
		b = appendF64(appendF64(b, c.mean), c.weight)
	}
	return b
}

func decodeCentroids(t *testing.T, cs []centroid) *LatencyDigest {
	t.Helper()
	d, err := DecodeLatency(encodeCentroids(cs))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func otherPrecisionHLL() *hll { return newHLL(hllPrecision + 1) }

func v4(i uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], i)
	return netip.AddrFrom4(b)
}

// fixedLatencies is the LCG of the Rust tests: skewed, long-tail values.
func fixedLatencies(n int, seed uint64) []float64 {
	x := seed
	out := make([]float64, n)
	for i := range out {
		x = x*6364136223846793005 + 1442695040888963407
		u := float64(x>>11) / float64(uint64(1)<<53)
		out[i] = 1 + float64(u*u*u*2000)
	}
	return out
}

func storedCentroids(t *testing.T, d *LatencyDigest) []centroid {
	t.Helper()
	r := reader{buf: d.ToBytes()}
	cs := make([]centroid, r.seqLen())
	for i := range cs {
		cs[i] = centroid{r.f64(), r.f64()}
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	return cs
}

func storedWeight(t *testing.T, d *LatencyDigest) float64 {
	t.Helper()
	return totalWeight(storedCentroids(t, d))
}

func rankOf(sorted []float64, estimate float64) float64 {
	n := sort.Search(len(sorted), func(i int) bool { return sorted[i] > estimate })
	return float64(n) / float64(len(sorted))
}

func singleAdds(values []float64) *LatencyDigest {
	d := &LatencyDigest{}
	for _, v := range values {
		d.Add(v)
	}
	return d
}

func TestLatencyMergeMatchesUnion(t *testing.T) {
	var a, b LatencyDigest
	a.Add(1, 2, 3, 4, 5)
	b.Add(6, 7, 8, 9, 10)
	m := MergeLatency([]*LatencyDigest{&a, &b})
	if got := m.Quantile(0.5); math.Abs(got-5.5) >= 1 {
		t.Fatalf("median %v", got)
	}
}

func TestLatencyRoundtrip(t *testing.T) {
	var a LatencyDigest
	a.Add(10, 20, 30)
	b, err := DecodeLatency(a.ToBytes())
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(a.Quantile(0.9)-b.Quantile(0.9)) >= 1e-9 {
		t.Fatalf("%v != %v", a.Quantile(0.9), b.Quantile(0.9))
	}
}

func TestLatencyEmptyDigestDoesNotPanic(t *testing.T) {
	var empty LatencyDigest
	if empty.Quantile(0.5) != 0 {
		t.Fatal("empty quantile")
	}
	restored, err := DecodeLatency(empty.ToBytes())
	if err != nil {
		t.Fatal(err)
	}
	if restored.Quantile(0.5) != 0 {
		t.Fatal("restored quantile")
	}
	merged := MergeLatency([]*LatencyDigest{{}, {}})
	if merged.Quantile(0.5) != 0 {
		t.Fatal("merged quantile")
	}
}

func TestUniquesMergeIsUnion(t *testing.T) {
	a, b := NewUniques(), NewUniques()
	for i := range uint32(1000) {
		a.AddIP(v4(i))
	}
	for i := uint32(500); i < 1500; i++ {
		b.AddIP(v4(i))
	}
	a.MergeFrom(b)
	count := float64(a.Count())
	if e := math.Abs(count-1500) / 1500; e >= 0.02 {
		t.Fatalf("merged count %v too far from 1500 (error %v)", count, e)
	}
}

func TestTopnMergeThenCapPreservesTail(t *testing.T) {
	var a, b TopN
	a.Add("x", 3, 30)
	a.Add("y", 1, 10)
	b.Add("x", 1, 10)
	b.Add("y", 2, 20)
	b.Add("z", 1, 10)
	a.Merge(&b)
	a.Cap(2)
	if a.Counts["x"].Requests != 4 || a.Counts["y"].Requests != 3 {
		t.Fatalf("counts %v", a.Counts)
	}
	if _, ok := a.Counts["z"]; ok {
		t.Fatal("z kept")
	}
	if a.Other.Requests != 1 {
		t.Fatalf("other %v", a.Other)
	}
}

func TestTopnTruncatesOversizedKeys(t *testing.T) {
	var tn TopN
	huge := strings.Repeat("a", MaxKeyBytes*4)
	tn.Add(huge, 1, 10)
	for k := range tn.Counts {
		if len(k) != MaxKeyBytes {
			t.Fatalf("key len %d", len(k))
		}
	}
	tn.Add(huge+"different-tail", 1, 10)
	if len(tn.Counts) != 1 {
		t.Fatalf("keys %d", len(tn.Counts))
	}
	for _, c := range tn.Counts {
		if c.Requests != 2 {
			t.Fatalf("requests %d", c.Requests)
		}
	}
}

func TestTopnTruncatesMultibyteKeysWithoutPanicking(t *testing.T) {
	var tn TopN
	tn.Add(strings.Repeat("€", MaxKeyBytes), 1, 10)
	for k := range tn.Counts {
		if len(k) > MaxKeyBytes || len(k) <= MaxKeyBytes-3 {
			t.Fatalf("key len %d", len(k))
		}
		if !utf8.ValidString(k) || strings.Trim(k, "€") != "" {
			t.Fatal("key split a character")
		}
	}
}

func TestAddBoundedCapsGrowthWithinTheWindow(t *testing.T) {
	const topn = 10
	var tn TopN
	for i := range 10_000 {
		tn.AddBounded("/k"+strconv.Itoa(i), 1, 1, topn)
		if len(tn.Counts) > topn*SoftCapTrigger {
			t.Fatalf("map grew past the soft cap at key %d: %d", i, len(tn.Counts))
		}
	}
	var kept uint64
	for _, c := range tn.Counts {
		kept += c.Requests
	}
	if kept+tn.Other.Requests != 10_000 {
		t.Fatalf("kept %d + other %d", kept, tn.Other.Requests)
	}
}

func TestAddBoundedIsANoOpBelowTheTrigger(t *testing.T) {
	const topn = 50
	var tn TopN
	for i := range topn * SoftCapTrigger {
		tn.AddBounded("/k"+strconv.Itoa(i), 1, 1, topn)
	}
	if len(tn.Counts) != topn*SoftCapTrigger {
		t.Fatalf("keys %d", len(tn.Counts))
	}
	if tn.Other != (Counts{}) {
		t.Fatalf("nothing should have been demoted yet: %v", tn.Other)
	}
}

func TestAddBoundedToleratesAZeroTopn(t *testing.T) {
	var tn TopN
	tn.AddBounded("/a", 1, 1, 0)
	if tn.Counts["/a"].Requests != 1 {
		t.Fatalf("counts %v", tn.Counts)
	}
}

func TestUniquesRoundtrip(t *testing.T) {
	a := NewUniques()
	for i := range uint32(250) {
		a.AddIP(v4(i))
	}
	before := a.Count()
	restored, err := DecodeUniques(a.ToBytes())
	if err != nil {
		t.Fatal(err)
	}
	after := restored.Count()
	if d := int64(before) - int64(after); d < -1 || d > 1 {
		t.Fatalf("roundtrip changed count: %d -> %d", before, after)
	}
}

func TestLatencyFromBytesAllZeroWeightCentroidsDoesNotPanic(t *testing.T) {
	restored := decodeCentroids(t, []centroid{{1, 0}, {2, 0}})
	if restored.digest != nil || restored.Quantile(0.5) != 0 {
		t.Fatal("expected an empty digest")
	}
}

func TestLatencyFromBytesNanMeanCentroidDoesNotPanic(t *testing.T) {
	if decodeCentroids(t, []centroid{{math.NaN(), 1}}).digest != nil {
		t.Fatal("expected an empty digest")
	}
}

func TestLatencyFromBytesFiltersInvalidKeepsValid(t *testing.T) {
	restored := decodeCentroids(t, []centroid{{5, 0}, {10, 1}})
	if restored.digest == nil || math.Abs(restored.Quantile(0.5)-10) >= 1e-9 {
		t.Fatalf("digest %v", restored.digest)
	}
}

func TestUniquesFromBytesRejectsIncompatiblePrecision(t *testing.T) {
	_, err := DecodeUniques(otherPrecisionHLL().appendTo(nil))
	if err == nil {
		t.Fatal("expected incompatible-precision sketch to be rejected")
	}
	if want := "codec: incompatible HLL precision: precisions must be equal"; err.Error() != want {
		t.Fatalf("error %q, want %q", err, want)
	}
}

func TestUniquesMergeBytesUnionsAndRejectsIncompatiblePrecision(t *testing.T) {
	other := NewUniques()
	for i := range uint32(3) {
		other.AddIP(v4(i))
	}
	a := NewUniques()
	a.AddIP(v4(2))
	a.AddIP(v4(9))

	if err := a.MergeBytes(other.ToBytes()); err != nil {
		t.Fatal(err)
	}
	if a.Count() != 4 {
		t.Fatalf("count %d", a.Count())
	}
	if a.MergeBytes(otherPrecisionHLL().appendTo(nil)) == nil {
		t.Fatal("other precision accepted")
	}
	if a.MergeBytes([]byte("garbage")) == nil {
		t.Fatal("garbage accepted")
	}
	if a.Count() != 4 {
		t.Fatalf("a rejected sketch must not change the union: %d", a.Count())
	}
}

func TestUniquesMergeFromIncompatiblePrecisionDoesNotPanic(t *testing.T) {
	a := NewUniques()
	a.AddIP(v4(1))
	before := a.Count()
	a.MergeFrom(&Uniques{h: otherPrecisionHLL()})
	if a.Count() != before {
		t.Fatalf("incompatible merge should be a no-op: %d -> %d", before, a.Count())
	}
}

func TestLatencySingleAddsLoseNoValues(t *testing.T) {
	values := fixedLatencies(10_007, 7)
	d := singleAdds(values)
	lo, hi := slices.Min(values), slices.Max(values)
	n := float64(len(values))

	if w := storedWeight(t, d); w != n {
		t.Fatalf("weight %v", w)
	}
	stored := storedCentroids(t, d)
	if len(stored) > maxCentroids || stored[0].mean != lo || stored[len(stored)-1].mean != hi {
		t.Fatalf("stored %d centroids, ends %v %v", len(stored), stored[0], stored[len(stored)-1])
	}
	if d.Quantile(0) != lo || d.Quantile(1) != hi {
		t.Fatal("quantile ends")
	}

	small := singleAdds([]float64{3, 1, 2})
	if small.Quantile(0.5) != 2 {
		t.Fatalf("small median %v", small.Quantile(0.5))
	}

	merged := MergeLatency([]*LatencyDigest{d, small, {}})
	if w := storedWeight(t, merged); w != n+3 {
		t.Fatalf("merged weight %v", w)
	}
	if merged.Quantile(0) != min(1, lo) || merged.Quantile(1) != hi {
		t.Fatal("merged ends")
	}

	restored, err := DecodeLatency(merged.ToBytes())
	if err != nil {
		t.Fatal(err)
	}
	if w := storedWeight(t, restored); w != n+3 {
		t.Fatalf("restored weight %v", w)
	}
}

func TestLatencySingleAddsDropInvalidValues(t *testing.T) {
	d := singleAdds([]float64{math.NaN(), math.Inf(1), -1, 4, math.Inf(-1)})
	if storedWeight(t, d) != 1 || d.Quantile(0.5) != 4 {
		t.Fatal("invalid values kept")
	}
	var onlyInvalid, empty LatencyDigest
	onlyInvalid.Add(math.NaN())
	if !bytes.Equal(onlyInvalid.ToBytes(), empty.ToBytes()) {
		t.Fatal("NaN changed the blob")
	}
}

func TestLatencyQuantilesMatchUnbufferedReference(t *testing.T) {
	values := fixedLatencies(50_000, 11)
	var reference []centroid
	var d LatencyDigest
	for _, v := range values {
		reference = compress(fromCentroids(append(slices.Clone(reference), centroid{v, 1})), maxCentroids)
		d.Add(v)
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)

	for _, q := range []float64{0.5, 0.75, 0.9, 0.95, 0.99, 0.999} {
		old := estimateQuantile(reference, q)
		cur := d.Quantile(q)
		newRank, oldRank := rankOf(sorted, cur), rankOf(sorted, old)
		if math.Abs(newRank-q) > 0.01 || math.Abs(newRank-oldRank) > 0.01 {
			t.Fatalf("q=%v: new=%v (rank %v), old=%v (rank %v)", q, cur, newRank, old, oldRank)
		}
	}
}

func TestLatencySmallDigestBytesMatchPreBufferGolden(t *testing.T) {
	golden := []byte{
		6, 0, 0, 0, 0, 0, 0, 240, 63, 0, 0, 0, 0, 0, 0, 240, 63, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 0,
		0, 0, 0, 240, 63, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 240, 63, 0, 0, 0, 0, 0, 0, 8,
		64, 0, 0, 0, 0, 0, 0, 240, 63, 0, 0, 0, 0, 0, 0, 16, 64, 0, 0, 0, 0, 0, 0, 240, 63, 0, 0,
		0, 0, 0, 0, 20, 64, 0, 0, 0, 0, 0, 0, 240, 63,
	}
	if got := singleAdds([]float64{5, 1, 3, 2, 4, 2}).ToBytes(); !bytes.Equal(got, golden) {
		t.Fatalf("got %v", got)
	}
}

func TestLatencyPreBufferGoldenBlobDecodes(t *testing.T) {
	raw, err := os.ReadFile("testdata/latency_pre_buffer_1000.hex")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	old, err := DecodeLatency(blob)
	if err != nil {
		t.Fatal(err)
	}
	if w := storedWeight(t, old); w != 1000 {
		t.Fatalf("weight %v", w)
	}
	for q, want := range map[float64]float64{0.5: 97.57797178538388, 0.9: 182.307, 0.95: 191.4138392857143, 0.99: 198.1755} {
		if got := old.Quantile(q); got != want {
			t.Fatalf("q=%v: %v, want %v", q, got, want)
		}
	}
	cur := singleAdds(fixedLatencies(500, 3))
	if w := storedWeight(t, MergeLatency([]*LatencyDigest{old, cur})); w != 1500 {
		t.Fatalf("merged weight %v", w)
	}
}

func TestLatencyBytesKeepV1Layout(t *testing.T) {
	stored := storedCentroids(t, singleAdds(fixedLatencies(1_000, 5)))
	if len(stored) > maxCentroids {
		t.Fatalf("%d centroids", len(stored))
	}
	for i, c := range stored {
		if c.weight <= 0 || i > 0 && stored[i-1].mean > c.mean {
			t.Fatalf("centroid %d: %v", i, c)
		}
	}
	if w := totalWeight(stored); w != 1000 {
		t.Fatalf("weight %v", w)
	}
}

func TestTopnPreFoldhashGoldenBlobDecodes(t *testing.T) {
	golden := []byte{2, 2, 47, 97, 3, 30, 2, 47, 98, 1, 10, 0, 0}
	tn, err := DecodeTopN(golden)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Counts{"/a": {3, 30}, "/b": {1, 10}}
	if !maps.Equal(tn.Counts, want) || tn.Other != (Counts{}) {
		t.Fatalf("decoded %v %v", tn.Counts, tn.Other)
	}
	restored, err := DecodeTopN(tn.ToBytes())
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(restored.Counts, tn.Counts) {
		t.Fatalf("restored %v", restored.Counts)
	}
}

func TestTopnCapKeepsHighestAndFoldsRest(t *testing.T) {
	var tn TopN
	for i := uint64(1); i <= 20; i++ {
		tn.Add("/k"+strconv.FormatUint(i, 10), i, i*10)
	}
	tn.Cap(5)
	want := map[string]Counts{}
	for i := uint64(16); i <= 20; i++ {
		want["/k"+strconv.FormatUint(i, 10)] = Counts{i, i * 10}
	}
	if !maps.Equal(tn.Counts, want) {
		t.Fatalf("kept %v", tn.Counts)
	}
	if tn.Other != (Counts{120, 1200}) {
		t.Fatalf("other %v", tn.Other)
	}
}

func TestTopNAddKeepsBlobsDecodable(t *testing.T) {
	var tn TopN
	tn.Add("/caf\xe9", 1, 2)
	d, err := DecodeTopN(tn.ToBytes())
	if err != nil {
		t.Fatal(err)
	}
	if d.Counts["/caf\uFFFD"] != (Counts{1, 2}) {
		t.Fatalf("decoded %v", d.Counts)
	}
	if _, err := DecodeTopN([]byte{1, 1, 0xe9, 0, 0, 0, 0}); err == nil {
		t.Fatal("invalid UTF-8 key accepted")
	}
}
