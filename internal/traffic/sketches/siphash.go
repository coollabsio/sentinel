package sketches

import (
	"encoding/binary"
	"math/bits"
)

// sip13 is SipHash-1-3 with a zero key, as Rust's
// BuildHasherDefault<siphasher::sip::SipHasher13> computes it.
func sip13(msg []byte) uint64 {
	v0 := uint64(0x736f6d6570736575)
	v1 := uint64(0x646f72616e646f6d)
	v2 := uint64(0x6c7967656e657261)
	v3 := uint64(0x7465646279746573)
	round := func() {
		v0 += v1
		v1 = bits.RotateLeft64(v1, 13)
		v1 ^= v0
		v0 = bits.RotateLeft64(v0, 32)
		v2 += v3
		v3 = bits.RotateLeft64(v3, 16)
		v3 ^= v2
		v0 += v3
		v3 = bits.RotateLeft64(v3, 21)
		v3 ^= v0
		v2 += v1
		v1 = bits.RotateLeft64(v1, 17)
		v1 ^= v2
		v2 = bits.RotateLeft64(v2, 32)
	}
	n := len(msg)
	for len(msg) >= 8 {
		m := binary.LittleEndian.Uint64(msg)
		v3 ^= m
		round()
		v0 ^= m
		msg = msg[8:]
	}
	b := uint64(n&0xff) << 56
	for i, c := range msg {
		b |= uint64(c) << (8 * i)
	}
	v3 ^= b
	round()
	v0 ^= b
	v2 ^= 0xff
	round()
	round()
	round()
	return v0 ^ v1 ^ v2 ^ v3
}

// hashIP hashes a [u8; 16] the way Rust's `impl Hash for [T; N]` feeds it:
// a usize length prefix (write_usize, 8 bytes LE), then the bytes.
func hashIP(octets [16]byte) uint64 {
	var msg [24]byte
	binary.LittleEndian.PutUint64(msg[:8], 16)
	copy(msg[8:], octets[:])
	return sip13(msg[:])
}
