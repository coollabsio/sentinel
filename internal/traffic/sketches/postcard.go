package sketches

import (
	"encoding/binary"
	"errors"
	"math"
	"unicode/utf8"
)

// The postcard wire-format subset the sketch structs use: LEB128 varints for
// u32/u64/usize and lengths, raw u8, little-endian f64, a 0/1 Option tag, and
// zero bytes for unit values.

var (
	errUnexpectedEnd = errors.New("Hit the end of buffer, expected more data")
	errBadVarint     = errors.New("Found a varint that didn't terminate. Is the usize too big for this platform?")
	errBadUTF8       = errors.New("Tried to parse invalid utf-8")
	errBadOption     = errors.New("Found an Option discriminant that wasn't 0 or 1")
)

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendF64(b []byte, f float64) []byte {
	return binary.LittleEndian.AppendUint64(b, math.Float64bits(f))
}

func appendString(b []byte, s string) []byte {
	b = appendVarint(b, uint64(len(s)))
	return append(b, s...)
}

// reader decodes postcard values from buf. Like postcard::from_bytes, it never
// requires the whole input to be consumed.
type reader struct {
	buf []byte
	err error
}

func (r *reader) fail(err error) {
	if r.err == nil {
		r.err = err
	}
}

func (r *reader) u8() byte {
	if r.err != nil {
		return 0
	}
	if len(r.buf) == 0 {
		r.fail(errUnexpectedEnd)
		return 0
	}
	v := r.buf[0]
	r.buf = r.buf[1:]
	return v
}

func (r *reader) take(n uint64) []byte {
	if r.err != nil {
		return nil
	}
	if uint64(len(r.buf)) < n {
		r.fail(errUnexpectedEnd)
		return nil
	}
	v := r.buf[:n]
	r.buf = r.buf[n:]
	return v
}

// varint reads a varint of a bits-wide integer, rejecting it exactly where
// postcard's try_take_varint_u{32,64} do.
func (r *reader) varint(bits int) uint64 {
	maxBytes := (bits + 6) / 7
	maxLast := byte(1)<<(bits%7) - 1
	var out uint64
	for i := range maxBytes {
		b := r.u8()
		if r.err != nil {
			return 0
		}
		out |= uint64(b&0x7f) << (7 * i)
		if b&0x80 == 0 {
			if i == maxBytes-1 && b > maxLast {
				r.fail(errBadVarint)
				return 0
			}
			return out
		}
	}
	r.fail(errBadVarint)
	return 0
}

func (r *reader) u32() uint32 { return uint32(r.varint(32)) }
func (r *reader) u64() uint64 { return r.varint(64) }

func (r *reader) f64() float64 {
	b := r.take(8)
	if r.err != nil {
		return 0
	}
	return math.Float64frombits(binary.LittleEndian.Uint64(b))
}

func (r *reader) str() string {
	b := r.take(r.u64())
	if r.err != nil {
		return ""
	}
	if !utf8.Valid(b) {
		r.fail(errBadUTF8)
		return ""
	}
	return string(b)
}

func (r *reader) option() bool {
	switch r.u8() {
	case 0:
		return false
	case 1:
		return true
	default:
		r.fail(errBadOption)
		return false
	}
}

// seqLen reads a sequence length, bounded by the bytes left so a corrupt
// length cannot drive a huge allocation (every element takes at least one byte).
func (r *reader) seqLen() int {
	n := r.u64()
	if r.err == nil && n > uint64(len(r.buf)) {
		r.fail(errUnexpectedEnd)
		return 0
	}
	return int(n)
}
