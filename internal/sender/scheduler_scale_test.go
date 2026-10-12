package sender

import (
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/state"
)

func TestScheduler_MarkHave50kIsCheap(t *testing.T) {
	const n = 50_000
	have := state.NewBitfield(n)
	s := NewScheduler(have, n, 4<<20)
	start := time.Now()
	for i := 0; i < n; i++ {
		if !s.MarkHave(uint32(i)) {
			t.Fatalf("first have %d should be new", i)
		}
	}
	if s.MarkHave(0) {
		t.Fatal("duplicate have must not be new")
	}
	if !s.hasPiece(n-1) || s.hasPiece(uint32(n)) {
		t.Fatal("hasPiece bounds")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("50k MarkHave took %s", elapsed)
	}
}
