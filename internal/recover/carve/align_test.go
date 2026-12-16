package carve

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func unicodePST(size int) []byte {
	b := bytes.Repeat([]byte{0x5a}, size)
	copy(b, "!BDN")
	binary.LittleEndian.PutUint16(b[10:], 23)
	binary.LittleEndian.PutUint64(b[184:], uint64(size))
	return b
}

// Hits after the first read buffer must still be found. Before 1.4.6 the
// sector stride drifted by the overlap length after the first buffer.
func TestScanner_FindsHitsBeyondFirstBuffer(t *testing.T) {
	img := make([]byte, 64*1024)
	pst := unicodePST(40 * 1024)
	copy(img[20*1024:], pst) // sector-aligned, past several 4 KiB buffers
	dir := t.TempDir()
	sigs := SignaturesByExtension(BuiltinSignatures(), []string{".pst"})
	sc := NewScanner(bytes.NewReader(img), Config{Signatures: sigs[:1], BufferSize: 4096, CarveFiles: true, OutputDir: dir})
	hits, err := sc.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].DiskOffset != 20*1024 {
		t.Fatalf("hits = %+v, want one at %d", hits, 20*1024)
	}
	got, err := os.ReadFile(hits[0].OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pst) {
		t.Fatalf("carved %d bytes, want the %d-byte PST exactly", len(got), len(pst))
	}
}

// A "!BDN" whose header gives no size is listed but not carved to MaxSize.
func TestScanner_UnsizablePSTNotCarved(t *testing.T) {
	img := make([]byte, 8192)
	copy(img[512:], "!BDN")
	dir := t.TempDir()
	sigs := SignaturesByExtension(BuiltinSignatures(), []string{".pst"})
	hits, err := NewScanner(bytes.NewReader(img), Config{Signatures: sigs[:1], CarveFiles: true, OutputDir: dir}).Scan()
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].Recovered {
		t.Fatalf("hits = %+v, want one unrecovered hit", hits)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*")); len(m) != 0 {
		t.Fatalf("carved files %v, want none", m)
	}
}

func TestPSTSize_ANSI(t *testing.T) {
	b := make([]byte, 600)
	copy(b, "!BDN")
	binary.LittleEndian.PutUint16(b[10:], 14)
	binary.LittleEndian.PutUint32(b[168:], 271360)
	n, err := PSTSize(bytes.NewReader(b))
	if err != nil || n != 271360 {
		t.Fatalf("PSTSize = %d, %v", n, err)
	}
}
