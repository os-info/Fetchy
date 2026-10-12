package formats

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSplitWriter(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "test.img")

	// Split at 100 bytes
	w, err := NewSplitWriter(basePath, 100)
	if err != nil {
		t.Fatal(err)
	}

	// Write 250 bytes -> should create 3 segments
	data := make([]byte, 250)
	for i := range data {
		data[i] = byte(i % 256)
	}

	n, err := w.Write(data)
	if err != nil {
		t.Fatal(err)
	}
	if n != 250 {
		t.Errorf("wrote %d, want 250", n)
	}

	if err := w.Finalize(); err != nil {
		t.Fatal(err)
	}

	// Verify 3 segment files
	for i, expected := range []int{100, 100, 50} {
		segPath := filepath.Join(dir, segmentName("test.img", i+1))
		info, err := os.Stat(segPath)
		if err != nil {
			t.Fatalf("segment %d not found: %v", i+1, err)
		}
		if info.Size() != int64(expected) {
			t.Errorf("segment %d size = %d, want %d", i+1, info.Size(), expected)
		}
	}

	if w.BytesWritten() != 250 {
		t.Errorf("BytesWritten = %d, want 250", w.BytesWritten())
	}
}
