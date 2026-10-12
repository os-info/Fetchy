package ewf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestE01Writer_Basic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.E01")

	w, err := NewWriter(path)
	if err != nil {
		t.Fatal(err)
	}

	w.SetMetadata("case_number", "TEST-001")
	w.SetMetadata("examiner", "Test User")

	// Write 64KB of data
	data := make([]byte, 64*1024)
	for i := range data {
		data[i] = byte(i % 256)
	}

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

	// Verify file exists and has EWF signature
	e01Path := filepath.Join(dir, "test.E01")
	f, err := os.Open(e01Path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	sig := make([]byte, 8)
	f.Read(sig)
	if sig[0] != 'E' || sig[1] != 'V' || sig[2] != 'F' {
		t.Errorf("invalid signature: %v", sig)
	}

	info, _ := f.Stat()
	if info.Size() == 0 {
		t.Error("E01 file is empty")
	}

	if w.BytesWritten() != int64(len(data)) {
		t.Errorf("BytesWritten = %d, want %d", w.BytesWritten(), len(data))
	}
}
