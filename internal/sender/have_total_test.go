package sender

import (
	"testing"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/state"
)

func TestHaveTotal_OnlyCountsNewHaves(t *testing.T) {
	m := &manifest.Manifest{
		PieceSize:   4,
		TotalPieces: 2,
		TotalSize:   8,
		Files:       []manifest.FileMeta{{Path: "f", Size: 8, PieceCount: 2}},
	}
	x := &v2xfer{
		m:     m,
		sched: NewScheduler(state.NewBitfield(2), 2, 4<<20),
	}
	x.seedProgress()
	if x.haveTotal.Load() != 0 {
		t.Fatalf("empty haveTotal=%d", x.haveTotal.Load())
	}
	mark := func(p uint32) {
		if x.sched.MarkHave(p) {
			if _, _, length, ok := m.PieceSpan(p); ok {
				x.haveTotal.Add(length)
			}
		}
	}
	mark(0)
	mark(0)
	if x.haveTotal.Load() != 4 {
		t.Fatalf("after piece 0: %d", x.haveTotal.Load())
	}
	mark(1)
	if x.haveTotal.Load() != 8 {
		t.Fatalf("after piece 1: %d", x.haveTotal.Load())
	}
}
