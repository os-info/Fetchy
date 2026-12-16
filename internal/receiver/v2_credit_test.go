package receiver

import (
	"testing"

	"github.com/os-info/Fetchy/internal/manifest"
)

// twoPieceCreditStalls models how the sender spends the join credit: two
// unsealed pieces, writers taking blocks from both whenever credit allows, and
// credit coming back only when a whole piece is verified (have + credit). It
// reports true when both pieces are part sent and no credit is left, the
// state that only the 30 s piece deadline used to break.
func twoPieceCreditStalls(credit uint32, pieceSize, blockSize int64) bool {
	left := [2]int64{pieceSize, pieceSize}
	cr := int64(credit)
	for left[0] > 0 || left[1] > 0 {
		progressed := false
		for i := range left {
			if left[i] == 0 {
				continue
			}
			b := min(blockSize, left[i])
			if cr < b {
				continue
			}
			cr -= b
			left[i] -= b
			progressed = true
			if left[i] == 0 {
				cr += pieceSize
			}
		}
		if !progressed {
			return true
		}
	}
	return false
}

// The measured stall: --piece-size 16, 4 connections, 16 MiB join credit.
func TestSessionCredit_PieceSize16FourConnsNoStall(t *testing.T) {
	const piece, block = int64(16 << 20), int64(256 << 10)
	oldCredit := uint32(4) * (4 << 20) // first release: 4 MiB per connection only
	if !twoPieceCreditStalls(oldCredit, piece, block) {
		t.Fatal("model must reproduce the old 16 MiB / two 16 MiB pieces stall")
	}
	got := sessionCredit(4, piece)
	if got != 64<<20 {
		t.Fatalf("credit=%d, want 64MiB", got)
	}
	if twoPieceCreditStalls(got, piece, block) {
		t.Fatalf("credit %d still stalls two %d-byte pieces", got, piece)
	}
}

func TestSessionCredit_CoversTwoPiecesForEveryCombination(t *testing.T) {
	if uint64(maxSessionCredit) < 2*uint64(manifest.MaxPieceSize) {
		t.Fatalf("cap %d below two max pieces", maxSessionCredit)
	}
	for conns := 0; conns <= 16; conns++ {
		for piece := int64(manifest.MinPieceSize); piece <= manifest.MaxPieceSize; piece *= 2 {
			c := sessionCredit(uint8(conns), piece)
			if uint64(c) < 2*uint64(piece) {
				t.Fatalf("conns=%d piece=%d credit=%d below two pieces", conns, piece, c)
			}
			if c > maxSessionCredit {
				t.Fatalf("conns=%d piece=%d credit=%d above cap", conns, piece, c)
			}
			for _, block := range []int64{16 << 10, 256 << 10, 1 << 20} {
				if block > piece {
					continue
				}
				if twoPieceCreditStalls(c, piece, block) {
					t.Fatalf("conns=%d piece=%d block=%d credit=%d stalls", conns, piece, block, c)
				}
			}
		}
	}
}

func TestSessionCredit_UnknownPieceSizeKeepsPerConnGrant(t *testing.T) {
	if got := sessionCredit(4, 0); got != 64<<20 {
		t.Fatalf("credit=%d, want 64MiB", got)
	}
	if got := sessionCredit(2, -1); got != 32<<20 {
		t.Fatalf("credit=%d, want 32MiB", got)
	}
}
