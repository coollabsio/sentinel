// Package sketches holds the mergeable traffic sketches: LatencyDigest
// (t-digest quantiles), Uniques (HyperLogLog++ distinct IPs) and TopN (capped
// exact counters). Their byte forms are the postcard blobs the Rust crate
// writes, so rows stay readable and writable across both implementations.
package sketches

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	maxCentroids = 100
	addBatch     = 256
	hllPrecision = 14

	// MaxKeyBytes is the longest TopN key kept, in bytes.
	MaxKeyBytes = 512
	// SoftCapTrigger is the multiple of topn at which AddBounded trims.
	SoftCapTrigger = 8
	softCapKeep    = 4
)

// ErrCodec marks a blob that failed to decode. Its text is "codec".
var ErrCodec = errors.New("codec")

func codecError(err error) error {
	return fmt.Errorf("%w: %w", ErrCodec, err)
}

// LatencyDigest is a mergeable approximate-quantile sketch over non-negative,
// finite latencies. The zero value is an empty digest.
type LatencyDigest struct {
	digest  []centroid
	pending []float64
}

// Add folds values in, dropping NaN, infinite and negative ones. Values are
// buffered and pooled into the digest every 256.
func (d *LatencyDigest) Add(values ...float64) {
	for _, v := range values {
		if !math.IsInf(v, 0) && !math.IsNaN(v) && v >= 0 {
			d.pending = append(d.pending, v)
		}
	}
	if len(d.pending) >= addBatch {
		d.digest = pool([]*LatencyDigest{d})
		d.pending = d.pending[:0]
	}
}

// pool merges the centroids and buffered values of ds into one fresh,
// compressed digest, or nil if they are all empty.
func pool(ds []*LatencyDigest) []centroid {
	var all []centroid
	for _, d := range ds {
		if d == nil {
			continue
		}
		all = append(all, d.digest...)
		for _, v := range d.pending {
			all = append(all, centroid{v, 1})
		}
	}
	if len(all) == 0 {
		return nil
	}
	return compress(fromCentroids(all), maxCentroids)
}

func (d *LatencyDigest) folded() []centroid {
	if len(d.pending) == 0 {
		return d.digest
	}
	return pool([]*LatencyDigest{d})
}

// MergeLatency merges digests, including their buffered values, into a new
// one. Nil entries count as empty.
func MergeLatency(ds []*LatencyDigest) *LatencyDigest {
	return &LatencyDigest{digest: pool(ds)}
}

// Quantile estimates the value at q (0..1), or 0 for an empty digest.
func (d *LatencyDigest) Quantile(q float64) float64 {
	cs := d.folded()
	if len(cs) == 0 {
		return 0
	}
	return estimateQuantile(cs, q)
}

// ToBytes encodes the centroids as a postcard Vec<(mean, weight)>.
func (d *LatencyDigest) ToBytes() []byte {
	cs := d.folded()
	b := appendVarint(make([]byte, 0, 1+16*len(cs)), uint64(len(cs)))
	for _, c := range cs {
		b = appendF64(appendF64(b, c.mean), c.weight)
	}
	return b
}

// DecodeLatency decodes ToBytes output. Centroids with weight <= 0 or a NaN
// mean are dropped; if none remain the digest is empty.
func DecodeLatency(b []byte) (*LatencyDigest, error) {
	r := reader{buf: b}
	cs := make([]centroid, r.seqLen())
	for i := range cs {
		cs[i] = centroid{r.f64(), r.f64()}
	}
	if r.err != nil {
		return nil, codecError(r.err)
	}
	return &LatencyDigest{digest: fromCentroids(cs)}, nil
}

// Uniques is a mergeable HyperLogLog++ distinct-count sketch over client IPs,
// hashed with zero-key SipHash-1-3 so blobs are stable and mergeable.
type Uniques struct {
	h *hll
}

// NewUniques returns an empty sketch.
func NewUniques() *Uniques {
	return &Uniques{h: newHLL(hllPrecision)}
}

// AddIP adds ip, hashing IPv4 as its IPv4-mapped IPv6 form. Invalid
// addresses are ignored.
func (u *Uniques) AddIP(ip netip.Addr) {
	if ip.IsValid() {
		u.h.insert(hashIP(ip.As16()))
	}
}

// MergeFrom unions o into u. A sketch of another precision is logged and
// skipped.
func (u *Uniques) MergeFrom(o *Uniques) {
	if err := u.h.merge(o.h); err != nil {
		slog.Warn("Uniques::merge_from: incompatible sketch, skipping merge", "error", err)
	}
}

// MergeBytes decodes a ToBytes blob and unions it into u. On error u is
// unchanged.
func (u *Uniques) MergeBytes(b []byte) error {
	o, err := parseHLL(b)
	if err != nil {
		return err
	}
	return u.h.merge(o)
}

// Count estimates the number of distinct IPs. Like the Rust crate, it first
// folds buffered hashes into the sparse list, which changes ToBytes output.
func (u *Uniques) Count() uint64 {
	return saturatingU64(math.Round(u.h.count()))
}

// ToBytes postcard-encodes the sketch, with the hash set sorted ascending.
func (u *Uniques) ToBytes() []byte {
	return u.h.appendTo(nil)
}

// DecodeUniques decodes ToBytes output, rejecting other precisions.
func DecodeUniques(b []byte) (*Uniques, error) {
	h, err := parseHLL(b)
	if err != nil {
		return nil, err
	}
	return &Uniques{h: h}, nil
}

func parseHLL(b []byte) (*hll, error) {
	h, err := decodeHLL(b)
	if err != nil {
		return nil, codecError(err)
	}
	if h.precision != hllPrecision {
		return nil, fmt.Errorf("%w: incompatible HLL precision: %w", ErrCodec, errIncompatiblePrecision)
	}
	if err := h.validate(); err != nil {
		return nil, fmt.Errorf("%w: corrupt HLL sketch: %w", ErrCodec, err)
	}
	return h, nil
}

// saturatingU64 converts like Rust's `f as u64`: NaN and negatives give 0,
// values past the range give the maximum.
func saturatingU64(f float64) uint64 {
	switch {
	case !(f > 0):
		return 0
	case f >= math.MaxUint64:
		return math.MaxUint64
	}
	return uint64(f)
}

// TruncateKey cuts key to at most MaxKeyBytes on a character boundary.
func TruncateKey(key string) string {
	if len(key) <= MaxKeyBytes {
		return key
	}
	end := 0
	for i := range key {
		if i > MaxKeyBytes {
			break
		}
		end = i
	}
	return key[:end]
}

// Counts is a (requests, bytes out) pair.
type Counts struct {
	Requests, Bytes uint64
}

func (c *Counts) add(o Counts) {
	c.Requests += o.Requests
	c.Bytes += o.Bytes
}

// TopN holds exact per-key counters, capped to the keys with the most
// requests, with the rest folded into Other. The zero value is empty.
type TopN struct {
	Counts map[string]Counts
	Other  Counts
}

// Add adds reqs and bytes to key, truncated by TruncateKey. Invalid UTF-8
// becomes U+FFFD: Rust keys are always valid UTF-8, and both decoders reject
// a blob that is not.
func (t *TopN) Add(key string, reqs, bytes uint64) {
	if t.Counts == nil {
		t.Counts = map[string]Counts{}
	}
	if !utf8.ValidString(key) {
		key = strings.ToValidUTF8(key, "\uFFFD")
	}
	key = TruncateKey(key)
	c := t.Counts[key]
	c.add(Counts{reqs, bytes})
	t.Counts[key] = c
}

// AddBounded is Add plus a soft cap: past topn*SoftCapTrigger keys it trims
// to topn*4, so a flood of distinct keys cannot grow the map for a whole
// window. A topn below 1 counts as 1.
func (t *TopN) AddBounded(key string, reqs, bytes uint64, topn int) {
	t.Add(key, reqs, bytes)
	topn = max(topn, 1)
	if len(t.Counts) > saturatingMul(topn, SoftCapTrigger) {
		t.Cap(saturatingMul(topn, softCapKeep))
	}
}

func saturatingMul(a, b int) int {
	if a > math.MaxInt/b {
		return math.MaxInt
	}
	return a * b
}

// Merge sums o into t key by key, without capping.
func (t *TopN) Merge(o *TopN) {
	if t.Counts == nil {
		t.Counts = make(map[string]Counts, len(o.Counts))
	}
	for k, v := range o.Counts {
		c := t.Counts[k]
		c.add(v)
		t.Counts[k] = c
	}
	t.Other.add(o.Other)
}

// Cap keeps the n keys with the most requests and folds the rest into Other.
// Ties are broken by key, so the result is deterministic.
func (t *TopN) Cap(n int) {
	n = max(n, 0)
	if len(t.Counts) <= n {
		return
	}
	keys := slices.SortedFunc(maps.Keys(t.Counts), func(a, b string) int {
		return cmp.Or(cmp.Compare(t.Counts[b].Requests, t.Counts[a].Requests), cmp.Compare(a, b))
	})
	for _, k := range keys[n:] {
		t.Other.add(t.Counts[k])
		delete(t.Counts, k)
	}
}

// ToBytes postcard-encodes the counters, with keys sorted.
func (t *TopN) ToBytes() []byte {
	b := appendVarint(nil, uint64(len(t.Counts)))
	for _, k := range slices.Sorted(maps.Keys(t.Counts)) {
		c := t.Counts[k]
		b = appendVarint(appendVarint(appendString(b, k), c.Requests), c.Bytes)
	}
	return appendVarint(appendVarint(b, t.Other.Requests), t.Other.Bytes)
}

// DecodeTopN decodes ToBytes output.
func DecodeTopN(b []byte) (*TopN, error) {
	r := reader{buf: b}
	n := r.seqLen()
	t := &TopN{Counts: make(map[string]Counts, n)}
	for range n {
		k := r.str()
		t.Counts[k] = Counts{r.u64(), r.u64()}
	}
	t.Other = Counts{r.u64(), r.u64()}
	if r.err != nil {
		return nil, codecError(r.err)
	}
	return t, nil
}
