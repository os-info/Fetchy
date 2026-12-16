package compress

import (
	"errors"
	"fmt"
	"math"

	"github.com/pierrec/lz4/v4"
)

// Adaptive per-block LZ4 for the v2 data plane. Hashes are always taken over
// the original bytes; this layer only changes what crosses the wire.

const (
	// BlockSampleSpan is the size of each of the BlockSamples slices that
	// the entropy check reads, spread evenly across the block.
	BlockSampleSpan = 1024
	BlockSamples    = 4
	// MaxSampleEntropy is the order-0 entropy (bits per byte) above which
	// a block is sent raw without trying LZ4. Random, encrypted and
	// already-compressed data sit at 7.9-8.0; text, logs, executables and
	// most filesystem metadata are well below 7.
	MaxSampleEntropy = 7.5
	// minBlockForLZ4 is the smallest block worth a compression attempt.
	minBlockForLZ4 = 4 << 10
)

// LZ4Block compresses blocks for one writer. It keeps its LZ4 state and
// output buffer between calls and is not safe for concurrent use.
type LZ4Block struct {
	c   lz4.Compressor
	dst []byte
}

// Encode returns the LZ4 block for src when it pays: the sample check
// passes and the result saves at least 1/32 of src (about 3%). Otherwise
// ok is false and src should go out raw. The returned slice is reused by
// the next call.
func (b *LZ4Block) Encode(src []byte) (out []byte, ok bool) {
	if len(src) < minBlockForLZ4 || !SampleWorthCompressing(src) {
		return nil, false
	}
	limit := len(src) - len(src)/32
	if cap(b.dst) < limit {
		b.dst = make([]byte, limit)
	}
	dst := b.dst[:limit]
	// A dst shorter than the bound makes the compressor give up (n == 0)
	// as soon as the output would not fit: that is the "not smaller" case.
	n, err := b.c.CompressBlock(src, dst)
	if err != nil || n <= 0 || n >= limit {
		return nil, false
	}
	return dst[:n], true
}

// SampleWorthCompressing reads BlockSamples slices of BlockSampleSpan bytes
// spread across data and reports whether their byte entropy is low enough
// that LZ4 may win. Order-0 entropy misses long repeats of random-looking
// data, so it can skip a block LZ4 would have shrunk; it never affects
// correctness, only the saving.
func SampleWorthCompressing(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	var freq [256]int
	total := 0
	if len(data) <= BlockSamples*BlockSampleSpan {
		for _, c := range data {
			freq[c]++
		}
		total = len(data)
	} else {
		stride := (len(data) - BlockSampleSpan) / (BlockSamples - 1)
		for i := 0; i < BlockSamples; i++ {
			s := data[i*stride : i*stride+BlockSampleSpan]
			for _, c := range s {
				freq[c]++
			}
			total += len(s)
		}
	}
	return entropyOf(&freq, total) <= MaxSampleEntropy
}

func entropyOf(freq *[256]int, total int) float64 {
	if total == 0 {
		return 0
	}
	n := float64(total)
	var e float64
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

// ErrBadLZ4Block is returned for any compressed block that is malformed or
// does not expand to exactly its declared length.
var ErrBadLZ4Block = errors.New("malformed lz4 block")

// DecodeLZ4Block expands src into a new buffer of exactly rawLen bytes.
// rawLen must be in (len(src), maxLen]: a compressed block that is not
// smaller than its original is never sent, and maxLen caps the allocation
// (the session's block size). Anything else, and any output that is not
// exactly rawLen bytes, is rejected before the caller writes a byte.
func DecodeLZ4Block(src []byte, rawLen, maxLen int) ([]byte, error) {
	if rawLen <= 0 || rawLen > maxLen {
		return nil, fmt.Errorf("%w: declared length %d outside 1..%d", ErrBadLZ4Block, rawLen, maxLen)
	}
	if len(src) == 0 || len(src) >= rawLen {
		return nil, fmt.Errorf("%w: %d compressed bytes for %d raw", ErrBadLZ4Block, len(src), rawLen)
	}
	dst := make([]byte, rawLen)
	n, err := lz4.UncompressBlock(src, dst)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadLZ4Block, err)
	}
	if n != rawLen {
		return nil, fmt.Errorf("%w: expanded to %d bytes, declared %d", ErrBadLZ4Block, n, rawLen)
	}
	return dst, nil
}

// IsZero reports whether every byte of b is zero.
func IsZero(b []byte) bool {
	for len(b) >= 8 {
		if b[0]|b[1]|b[2]|b[3]|b[4]|b[5]|b[6]|b[7] != 0 {
			return false
		}
		b = b[8:]
	}
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
