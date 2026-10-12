package state

import (
	"fmt"
)

// Bitfield is an in-memory have-map over global piece indexes [0, N).
// Bits are stored MSB-first within each byte (BitTorrent layout).
type Bitfield struct {
	n     int
	count int
	bits  []byte
}

// NewBitfield returns a clear bitfield of n pieces.
func NewBitfield(n int) *Bitfield {
	if n < 0 {
		n = 0
	}
	return &Bitfield{
		n:    n,
		bits: make([]byte, (n+7)/8),
	}
}

// ParseBitfield decodes a raw bitfield. len(raw) must be ceil(n/8).
func ParseBitfield(n int, raw []byte) (*Bitfield, error) {
	if n < 0 {
		n = 0
	}
	want := (n + 7) / 8
	if len(raw) != want {
		return nil, fmt.Errorf("state: bitfield length %d != %d", len(raw), want)
	}
	bits := make([]byte, len(raw))
	copy(bits, raw)
	b := &Bitfield{n: n, bits: bits}
	for i := 0; i < n; i++ {
		if b.Has(uint32(i)) {
			b.count++
		}
	}
	return b, nil
}

// N returns the number of pieces the bitfield covers.
func (b *Bitfield) N() int {
	return b.n
}

// Set marks piece i as have. Out-of-range indexes are ignored.
func (b *Bitfield) Set(i uint32) {
	if int(i) >= b.n {
		return
	}
	idx, mask := bitPos(i)
	if b.bits[idx]&mask == 0 {
		b.count++
	}
	b.bits[idx] |= mask
}

// Clear marks piece i as missing. Out-of-range indexes are ignored.
func (b *Bitfield) Clear(i uint32) {
	if int(i) >= b.n {
		return
	}
	idx, mask := bitPos(i)
	if b.bits[idx]&mask != 0 {
		b.count--
	}
	b.bits[idx] &^= mask
}

// Has reports whether piece i is set. Out-of-range indexes are false.
func (b *Bitfield) Has(i uint32) bool {
	if int(i) >= b.n {
		return false
	}
	idx, mask := bitPos(i)
	return b.bits[idx]&mask != 0
}

// Count returns the number of set bits in [0, N).
func (b *Bitfield) Count() int {
	return b.count
}

// Full reports whether every piece in [0, N) is set.
func (b *Bitfield) Full() bool {
	return b.count == b.n
}

// Bytes returns a copy of the raw bits, length ceil(N/8).
func (b *Bitfield) Bytes() []byte {
	out := make([]byte, len(b.bits))
	copy(out, b.bits)
	return out
}

func bitPos(i uint32) (int, byte) {
	return int(i / 8), 1 << (7 - (i % 8))
}
