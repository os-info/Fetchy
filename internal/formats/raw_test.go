package formats

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRawWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.img")

	w, err := NewRawWriter(path)
	if err != nil {
		t.Fatal(err)
	}

	data := []byte("Hello, forensic world!")
	n, err := w.Write(data)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(data) {
		t.Errorf("wrote %d, want %d", n, len(data))
	}

	if err := w.Finalize(); err != nil {
		t.Fatal(err)
	}

	// Verify file contents
	result, _ := os.ReadFile(path)
	if string(result) != string(data) {
		t.Error("content mismatch")
	}

	if w.BytesWritten() != int64(len(data)) {
		t.Errorf("BytesWritten = %d, want %d", w.BytesWritten(), len(data))
	}
}
