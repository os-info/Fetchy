package state

import "testing"

func TestBitfield_CountSetClearFull(t *testing.T) {
	b := NewBitfield(8)
	if b.Count() != 0 || b.Full() {
		t.Fatalf("empty: count=%d full=%v", b.Count(), b.Full())
	}
	b.Set(0)
	b.Set(0) // idempotent
	if b.Count() != 1 {
		t.Fatalf("set 0 twice: count=%d", b.Count())
	}
	b.Set(7)
	if b.Count() != 2 {
		t.Fatalf("set 7: count=%d", b.Count())
	}
	b.Clear(0)
	b.Clear(0)
	if b.Count() != 1 || !b.Has(7) {
		t.Fatalf("clear 0: count=%d has7=%v", b.Count(), b.Has(7))
	}
	for i := uint32(0); i < 8; i++ {
		b.Set(i)
	}
	if !b.Full() || b.Count() != 8 {
		t.Fatalf("full: count=%d full=%v", b.Count(), b.Full())
	}
}

func TestParseBitfield_Count(t *testing.T) {
	raw := []byte{0b1010_0000}
	b, err := ParseBitfield(4, raw)
	if err != nil {
		t.Fatal(err)
	}
	if b.Count() != 2 {
		t.Fatalf("count=%d want 2", b.Count())
	}
}
