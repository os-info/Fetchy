package state

import (
	"crypto/sha256"
	"os"
	"testing"
)

func TestStore_PieceHashesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir, "abc", 5, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	h1, h3 := sha256.Sum256([]byte("one")), sha256.Sum256([]byte("three"))
	if err := s.SaveHash(1, h1); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveHash(3, h3); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveHash(5, h3); err == nil {
		t.Fatal("out-of-range piece saved")
	}
	got := make([][32]byte, 5)
	n, err := s.LoadHashes(got)
	if err != nil || n != 2 {
		t.Fatalf("LoadHashes = %d, %v", n, err)
	}
	if got[1] != h1 || got[3] != h3 || got[0] != ([32]byte{}) || got[4] != ([32]byte{}) {
		t.Fatalf("hashes %x", got)
	}

	// Another piece layout under the same id loads nothing and is replaced.
	other, _ := NewStore(dir, "abc", 5, 2<<20)
	if n, _ := other.LoadHashes(make([][32]byte, 5)); n != 0 {
		t.Fatalf("foreign layout loaded %d hashes", n)
	}
	if err := other.SaveHash(0, h1); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.LoadHashes(make([][32]byte, 5)); n != 0 {
		t.Fatal("old layout survived a rewrite")
	}

	if err := other.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other.hashesPath); !os.IsNotExist(err) {
		t.Fatalf("Delete left the hash file: %v", err)
	}
}
