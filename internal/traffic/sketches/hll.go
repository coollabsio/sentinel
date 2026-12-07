package sketches

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/bits"
	"slices"
)

// A port of hyperloglogplus 0.4.1's HyperLogLogPlus with 6-bit RegistersPlus
// and its serde layout. Field names follow the crate. Integer arithmetic
// wraps like a Rust release build.

const (
	hllMinPrecision   = 4
	hllMaxPrecision   = 18
	hllPrimePrecision = 25
	regSize           = 6
	regPerWord        = 32 / regSize
	regMask           = 1<<regSize - 1
)

var errIncompatiblePrecision = errors.New("precisions must be equal")

type hll struct {
	precision uint8
	// counts is (registers, sparse registers, sparse size limit in bytes).
	counts    [3]uint64
	tmpset    map[uint32]struct{}
	sparse    difIntVec
	registers *registersPlus
}

// difIntVec stores ascending u32s as varint-encoded differences.
type difIntVec struct {
	count uint64
	last  uint32
	buf   []byte
}

func (d *difIntVec) push(v uint32) {
	diff := v - d.last
	for diff >= 0x80 {
		d.buf = append(d.buf, byte(diff)|0x80)
		diff >>= 7
	}
	d.buf = append(d.buf, byte(diff))
	d.last = v
	d.count++
}

// each calls f for every stored value. The buffer is validated on decode, so
// every varint terminates within five bytes.
func (d *difIntVec) each(f func(uint32)) {
	var last uint32
	for i := 0; i < len(d.buf); {
		var v uint32
		shift := 0
		for d.buf[i]&0x80 != 0 {
			v |= uint32(d.buf[i]&0x7f) << shift
			shift += 7
			i++
		}
		v |= uint32(d.buf[i]) << shift
		i++
		last += v
		f(last)
	}
}

func validVarints(buf []byte) bool {
	n := 0
	for _, b := range buf {
		n++
		if b&0x80 == 0 {
			n = 0
		} else if n == 5 {
			return false
		}
	}
	return n == 0
}

type registersPlus struct {
	buf   []uint32
	count uint64
	zeros uint64
}

func newRegisters(count uint64) *registersPlus {
	return &registersPlus{
		buf:   make([]uint32, (count+regPerWord-1)/regPerWord),
		count: count,
		zeros: count,
	}
}

func (r *registersPlus) setGreater(index uint64, value uint32) {
	qu, shift := index/regPerWord, uint32(index%regPerWord)*regSize
	cur := r.buf[qu] >> shift & regMask
	if value <= cur {
		return
	}
	if cur == 0 {
		r.zeros--
		r.buf[qu] |= value << shift
	} else {
		r.buf[qu] = r.buf[qu]&^(regMask<<shift) | value<<shift
	}
}

func (r *registersPlus) each(f func(i uint64, v uint32)) {
	var i uint64
	for _, w := range r.buf {
		for j := range regPerWord {
			if i == r.count {
				return
			}
			f(i, w>>(j*regSize)&regMask)
			i++
		}
	}
}

func newHLL(precision uint8) *hll {
	count := uint64(1) << precision
	return &hll{
		precision: precision,
		counts:    [3]uint64{count, 1 << (hllPrimePrecision - 1), 4 * count / regPerWord},
		tmpset:    map[uint32]struct{}{},
	}
}

func extract64(num uint64, hi, lo uint8) uint64 {
	return num << (64 - hi) >> (64 - (hi - lo))
}

func extract32(num uint32, hi, lo uint8) uint32 {
	return num << (32 - hi) >> (32 - (hi - lo))
}

func (h *hll) insert(hash uint64) {
	if h.registers != nil {
		index := hash >> (64 - h.precision)
		hash = hash<<h.precision | 1<<(h.precision-1)
		h.registers.setGreater(index, 1+uint32(bits.LeadingZeros64(hash)))
		return
	}
	h.tmpset[h.encodeHash(hash)] = struct{}{}
	if uint64(len(h.tmpset))*100 > h.counts[2] {
		h.mergeSparse()
	}
}

func (h *hll) encodeHash(hash uint64) uint32 {
	index := extract64(hash, 64, 64-hllPrimePrecision)
	if extract64(hash, 64-h.precision, 64-hllPrimePrecision) == 0 {
		hash = hash<<hllPrimePrecision | 1<<(hllPrimePrecision-1)
		zeros := 1 + uint32(bits.LeadingZeros64(hash))
		return uint32(index)<<7 | zeros<<1 | 1
	}
	return uint32(index << 1)
}

func (h *hll) index(code uint32) uint64 {
	if code&1 == 1 {
		return uint64(extract32(code, 32, 32-h.precision))
	}
	return uint64(extract32(code, hllPrimePrecision+1, hllPrimePrecision-h.precision+1))
}

func (h *hll) decodeHash(code uint32) (uint32, uint64) {
	if code&1 == 1 {
		return extract32(code, 7, 1) + uint32(hllPrimePrecision-h.precision), h.index(code)
	}
	hash := code << (32 - hllPrimePrecision + h.precision - 1)
	return uint32(bits.LeadingZeros32(hash)) + 1, h.index(code)
}

func (h *hll) sparseToNormal() {
	regs := newRegisters(h.counts[0])
	h.sparse.each(func(code uint32) {
		zeros, index := h.decodeHash(code)
		regs.setGreater(index, zeros)
	})
	h.registers = regs
	clear(h.tmpset)
	h.sparse = difIntVec{}
}

func (h *hll) mergeSparse() {
	codes := slices.Sorted(maps.Keys(h.tmpset))
	var buf difIntVec
	h.sparse.each(func(code uint32) {
		for len(codes) > 0 && codes[0] < code {
			buf.push(codes[0])
			codes = codes[1:]
		}
		if len(codes) > 0 && codes[0] == code {
			codes = codes[1:]
		}
		buf.push(code)
	})
	for _, c := range codes {
		buf.push(c)
	}
	h.sparse = buf
	clear(h.tmpset)
	if uint64(len(h.sparse.buf)) > h.counts[2] {
		h.sparseToNormal()
	}
}

func (h *hll) merge(o *hll) error {
	if h.precision != o.precision {
		return errIncompatiblePrecision
	}
	switch {
	case o.registers == nil && h.registers == nil:
		for c := range o.tmpset {
			h.tmpset[c] = struct{}{}
		}
		o.sparse.each(func(c uint32) { h.tmpset[c] = struct{}{} })
		if uint64(len(h.tmpset))*100 > h.counts[2] {
			h.mergeSparse()
		}
	case o.registers == nil:
		set := func(c uint32) {
			zeros, index := o.decodeHash(c)
			h.registers.setGreater(index, zeros)
		}
		for c := range o.tmpset {
			set(c)
		}
		o.sparse.each(set)
	default:
		if h.registers == nil {
			h.mergeSparse()
			if h.registers == nil {
				h.sparseToNormal()
			}
		}
		o.registers.each(h.registers.setGreater)
	}
	return nil
}

func linearCount(count, zeros uint64) float64 {
	return float64(count) * math.Log(float64(count)/float64(zeros))
}

func alpha(count uint64) float64 {
	switch count {
	case 16:
		return 0.673
	case 32:
		return 0.697
	case 64:
		return 0.709
	}
	return 0.7213 / (1 + 1.079/float64(count))
}

var thresholds = [...]float64{10, 10, 40, 80, 220, 400, 900, 1800, 3100, 6500, 11500, 20000, 50000, 120000, 350000}

func (h *hll) estimateBias(raw float64) float64 {
	estimates, biases := rawEstimateP14[:], biasP14[:]
	if raw <= estimates[0] {
		return biases[0]
	}
	if estimates[len(estimates)-1] <= raw {
		return biases[len(biases)-1]
	}
	idx, _ := slices.BinarySearchFunc(estimates, raw, cmp.Compare[float64])
	prv := idx - 1
	ratio := (raw - estimates[prv]) / (estimates[idx] - estimates[prv])
	return biases[prv] + float64(ratio*(biases[idx]-biases[prv]))
}

// count estimates the cardinality. Like the crate, it first folds tmpset into
// the sparse list, so it changes the serialized form.
func (h *hll) count() float64 {
	if h.registers == nil {
		h.mergeSparse()
	}
	if h.registers == nil {
		return linearCount(h.counts[1], h.counts[1]-h.sparse.count)
	}
	if zeros := h.registers.zeros; zeros != 0 {
		if c := linearCount(h.counts[0], zeros); c <= thresholds[h.precision-hllMinPrecision] {
			return c
		}
	}
	var sum float64
	h.registers.each(func(_ uint64, v uint32) { sum += 1 / float64(uint64(1)<<v) })
	raw := alpha(h.counts[0]) * float64(h.counts[0]*h.counts[0]) / sum
	if raw <= 5*float64(h.counts[0]) {
		raw -= h.estimateBias(raw)
	}
	return raw
}

func (h *hll) appendTo(b []byte) []byte {
	b = append(b, h.precision)
	for _, c := range h.counts {
		b = appendVarint(b, c)
	}
	b = appendVarint(b, uint64(len(h.tmpset)))
	for _, c := range slices.Sorted(maps.Keys(h.tmpset)) {
		b = appendVarint(b, uint64(c))
	}
	b = appendVarint(b, h.sparse.count)
	b = appendVarint(b, uint64(h.sparse.last))
	b = appendVarint(b, uint64(len(h.sparse.buf)))
	b = append(b, h.sparse.buf...)
	if h.registers == nil {
		return append(b, 0)
	}
	b = append(b, 1)
	b = appendVarint(b, uint64(len(h.registers.buf)))
	for _, w := range h.registers.buf {
		b = appendVarint(b, uint64(w))
	}
	b = appendVarint(b, h.registers.count)
	return appendVarint(b, h.registers.zeros)
}

// decodeHLL parses a postcard HyperLogLogPlus without validating it.
func decodeHLL(b []byte) (*hll, error) {
	r := reader{buf: b}
	h := &hll{precision: r.u8()}
	for i := range h.counts {
		h.counts[i] = r.u64()
	}
	n := r.seqLen()
	h.tmpset = make(map[uint32]struct{}, n)
	for range n {
		h.tmpset[r.u32()] = struct{}{}
	}
	h.sparse.count = r.u64()
	h.sparse.last = r.u32()
	h.sparse.buf = slices.Clone(r.take(uint64(r.seqLen())))
	if r.option() {
		regs := &registersPlus{buf: make([]uint32, r.seqLen())}
		for i := range regs.buf {
			regs.buf[i] = r.u32()
		}
		regs.count = r.u64()
		regs.zeros = r.u64()
		h.registers = regs
	}
	if r.err != nil {
		return nil, r.err
	}
	return h, nil
}

// validate rejects the corrupt layouts that make the Rust crate index out of
// bounds (and panic) on a later insert, merge or count.
func (h *hll) validate() error {
	want := uint64(1) << h.precision
	switch {
	case h.counts[0] != want:
		return fmt.Errorf("register count %d, want %d", h.counts[0], want)
	case !validVarints(h.sparse.buf):
		return errors.New("truncated sparse varint")
	case h.registers != nil && (h.registers.count != want || uint64(len(h.registers.buf)) != (want+regPerWord-1)/regPerWord):
		return errors.New("register buffer does not match precision")
	}
	return nil
}
