package state

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/os-info/Fetchy/internal/manifest"
)

func TestReconstructProgress_SkipsUnknownAndReportsKnown(t *testing.T) {
	dir := t.TempDir()
	p0 := []byte{1, 2, 3, 4}
	p1 := []byte{5, 6, 7, 8}
	if err := os.WriteFile(filepath.Join(dir, "img.bin"), append(p0, p1...), 0600); err != nil {
		t.Fatal(err)
	}
	m := &manifest.Manifest{
		PieceSize:   4,
		TotalPieces: 3,
		TotalSize:   12,
		Files:       []manifest.FileMeta{{Path: "img.bin", Size: 8, PieceCount: 2}},
	}
	h0 := sha256.Sum256(p0)
	var unknown [32]byte
	var calls int
	var lastMatched int
	var lastBytes int64
	bf, err := ReconstructProgress(dir, m, [][32]byte{h0, unknown, unknown}, 0, func(done, total, matched int, bytes int64) {
		calls++
		lastMatched = matched
		lastBytes = bytes
		if total != 3 {
			t.Errorf("total=%d", total)
		}
		if done > total {
			t.Errorf("done %d > total %d", done, total)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bf.Has(0) || bf.Has(1) || bf.Has(2) {
		t.Fatalf("have 0=%v 1=%v 2=%v", bf.Has(0), bf.Has(1), bf.Has(2))
	}
	if calls < 3 {
		t.Fatalf("progress calls=%d", calls)
	}
	if lastMatched != 1 {
		t.Fatalf("matched=%d", lastMatched)
	}
	if lastBytes != 4 {
		t.Fatalf("bytes=%d (unknown pieces must not be read)", lastBytes)
	}
}
