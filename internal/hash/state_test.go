package hash

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestHasherState_ResumeEqualsOnePass(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 70_001)
	algos := []string{AlgoSHA256, AlgoSHA3_256}
	one, _ := NewFileHasher(algos)
	_, _ = one.Write(data)
	want := one.Finish()

	for _, cut := range []int{0, 1, 64, 135, 136, len(data) / 2, len(data)} {
		h, _ := NewFileHasher(algos)
		_, _ = h.Write(data[:cut])
		st, err := h.State()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(st) // persisted across a process restart
		var back HasherState
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		r, err := RestoreFileHasher(algos, back)
		if err != nil {
			t.Fatal(err)
		}
		if r.Bytes() != int64(cut) {
			t.Fatalf("cut %d: bytes %d", cut, r.Bytes())
		}
		_, _ = r.Write(data[cut:])
		got := r.Finish()
		for _, a := range algos {
			if got.Algos[a] != want.Algos[a] {
				t.Fatalf("cut %d %s: %s != %s", cut, a, got.Algos[a], want.Algos[a])
			}
		}
		if got.Bytes != int64(len(data)) {
			t.Fatalf("cut %d: bytes %d", cut, got.Bytes)
		}
	}
}

func TestRestoreFileHasher_RejectsMismatch(t *testing.T) {
	h, _ := NewFileHasher([]string{AlgoSHA256})
	st, _ := h.State()
	if _, err := RestoreFileHasher([]string{AlgoSHA3_256}, st); err == nil {
		t.Fatal("restored under a different algorithm")
	}
	if _, err := RestoreFileHasher([]string{AlgoSHA256, AlgoSHA3_256}, st); err == nil {
		t.Fatal("restored with a different algorithm set")
	}
	st.States[0] = []byte("garbage")
	if _, err := RestoreFileHasher([]string{AlgoSHA256}, st); err == nil {
		t.Fatal("restored garbage state")
	}
}
