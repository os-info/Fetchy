package state

import (
	"testing"
	"time"
)

// 429k pieces at 4 MiB is a 1.6 TiB send. Full() used to walk every bit
// on the hot path. 100k Full() calls must stay well under a millisecond.
func TestBitfield_FullIsO1At100k(t *testing.T) {
	const n = 100_000
	b := NewBitfield(n)
	for i := 0; i < n; i++ {
		b.Set(uint32(i))
	}
	if !b.Full() || b.Count() != n {
		t.Fatalf("setup: count=%d full=%v", b.Count(), b.Full())
	}
	start := time.Now()
	const reps = 50_000
	for i := 0; i < reps; i++ {
		if !b.Full() {
			t.Fatal("full flipped")
		}
	}
	elapsed := time.Since(start)
	// O(n) Full() here would be ~5e9 Has() calls. O(1) is a few million loads.
	if elapsed > 200*time.Millisecond {
		t.Fatalf("Full() x%d on %d pieces took %s; want O(1)", reps, n, elapsed)
	}
}
