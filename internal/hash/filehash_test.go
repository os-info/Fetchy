package hash

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/sha3"
)

func TestParseAlgos(t *testing.T) {
	got, err := ParseAlgos("sha256, SHA3-256")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != AlgoSHA256 || got[1] != AlgoSHA3_256 {
		t.Fatalf("got %v", got)
	}
	if _, err := ParseAlgos("md5"); err == nil {
		t.Fatal("md5 should be rejected")
	}
	if _, err := ParseAlgos(""); err != nil {
		t.Fatal(err)
	}
}

func TestFileHasher_MatchesStdlib(t *testing.T) {
	data := []byte("The quick brown fox jumps over the lazy dog")
	h, err := NewFileHasher([]string{AlgoSHA256, AlgoSHA3_256})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Write(data); err != nil {
		t.Fatal(err)
	}
	d := h.Finish()
	want256 := sha256.Sum256(data)
	want3 := sha3.Sum256(data)
	if d.Algos[AlgoSHA256] != hex.EncodeToString(want256[:]) {
		t.Fatalf("sha256 %s", d.Algos[AlgoSHA256])
	}
	if d.Algos[AlgoSHA3_256] != hex.EncodeToString(want3[:]) {
		t.Fatalf("sha3-256 %s", d.Algos[AlgoSHA3_256])
	}
	if d.Bytes != int64(len(data)) {
		t.Fatalf("bytes %d", d.Bytes)
	}
}

func TestHashFile_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bf")
	data := bytes.Repeat([]byte("x"), 4096)
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	d, err := HashFile(p, []string{AlgoSHA256})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if d.Algos[AlgoSHA256] != hex.EncodeToString(sum[:]) {
		t.Fatalf("file hash %s", d.Algos[AlgoSHA256])
	}
}

func TestHashFileProgress_Reports(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bf")
	data := bytes.Repeat([]byte("y"), 64<<10)
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	var last, total int64
	calls := 0
	_, err := HashFileProgress(p, []string{AlgoSHA256}, func(done, tot int64) {
		calls++
		last, total = done, tot
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls < 2 || last != int64(len(data)) || total != int64(len(data)) {
		t.Fatalf("calls=%d last=%d total=%d", calls, last, total)
	}
}

func TestDigestsMatch(t *testing.T) {
	a := FileDigest{Bytes: 3, Algos: map[string]string{AlgoSHA256: "aa"}}
	b := FileDigest{Bytes: 3, Algos: map[string]string{AlgoSHA256: "aa"}}
	if err := Compare(a, b); err != nil {
		t.Fatal(err)
	}
	b.Algos[AlgoSHA256] = "bb"
	err := Compare(a, b)
	if err == nil {
		t.Fatal("expected mismatch")
	}
	if !strings.Contains(err.Error(), AlgoSHA256) {
		t.Fatalf("error should name algo: %v", err)
	}
}
