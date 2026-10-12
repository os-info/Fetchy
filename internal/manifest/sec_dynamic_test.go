package manifest

// H-2 / L-1 / M-6 probes are inverted (Validate must reject).

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestSecPieceAmplification(t *testing.T) {
	const pieceSize = int64(MinPieceSize)
	size := int64(MaxTotalSize)
	pieceCount := PieceCountFor(size, pieceSize)
	m := &Manifest{
		ID: "amp", Created: time.Now(), TotalSize: size,
		PieceSize: pieceSize, BlockSize: MinBlockSize, TotalPieces: pieceCount,
		Files: []FileMeta{{Path: "x", Size: size, PieceCount: pieceCount}},
	}
	if err := m.Validate(); err == nil {
		t.Fatal("H-2a: amplifying manifest must fail Validate")
	}
}

func TestSecPieceAmplificationPieceSizeZero(t *testing.T) {
	m := &Manifest{
		ID: "amp0", Created: time.Now(), TotalSize: 0,
		PieceSize: 0, TotalPieces: 2147483647,
		Files: []FileMeta{{Path: "x", Size: 0, PieceCount: 0}},
	}
	if err := m.Validate(); err == nil {
		t.Fatal("H-2b: PieceSize=0 huge TotalPieces must fail Validate")
	}
}

func TestSecWindowsADSAndReservedNames(t *testing.T) {
	base := &Manifest{
		ID: "w", Created: time.Now(), PieceSize: MinPieceSize, BlockSize: MinBlockSize,
	}
	cases := []struct {
		path string
		want string
	}{
		{"NUL", "reject reserved"},
		{"CON", "reject reserved"},
		{"report:hidden", "reject ADS"},
		{"foo:bar", "reject colon"},
	}
	for _, tc := range cases {
		m := *base
		m.Files = []FileMeta{{Path: tc.path, Size: 0}}
		if err := m.Validate(); err == nil {
			t.Fatalf("accepted %q", tc.path)
		}
	}
}

func TestSecChunkOffsetOverflow(t *testing.T) {
	m := &Manifest{
		ID: "ovf", Created: time.Now(),
		Files: []FileMeta{{
			Path: "x", Size: 100,
			Chunks: []ChunkMeta{{Index: 0, Offset: math.MaxInt64 - 5, Size: 10, Hash: strings.Repeat("ab", 32)}},
		}},
	}
	if err := m.Validate(); err == nil {
		t.Fatal("L-1: Offset+Size overflow must fail Validate")
	}
}
