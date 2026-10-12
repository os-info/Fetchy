package sender

import (
	"testing"
	"time"
)

func TestBitfieldWait_FloorAndCap(t *testing.T) {
	if got := bitfieldWait(0); got != 30*time.Second {
		t.Fatalf("empty: %s", got)
	}
	// 1.64 TiB / 500 MiB/s ≈ 3280s + 30s, still under 2h.
	tb := int64(1640) << 30
	got := bitfieldWait(tb)
	if got < 30*time.Minute || got > 2*time.Hour {
		t.Fatalf("1.64TiB wait %s", got)
	}
	if got := bitfieldWait(1 << 50); got != 2*time.Hour {
		t.Fatalf("cap: %s", got)
	}
}
