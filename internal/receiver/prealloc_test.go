package receiver

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// preallocate on this OS: the file gets the full size, data already in it
// stays, and a larger file is not cut.
func TestPreallocate_SizeAndKeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f.bin")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	head := []byte("evidence-head")
	if _, err := f.WriteAt(head, 0); err != nil {
		t.Fatal(err)
	}
	const size = 3<<20 + 123
	if err := preallocate(f, size); err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat()
	if err != nil || info.Size() != size {
		t.Fatalf("size %v %v, want %d", info, err, size)
	}
	got := make([]byte, len(head))
	if _, err := f.ReadAt(got, 0); err != nil || !bytes.Equal(got, head) {
		t.Fatalf("existing data changed: %q %v", got, err)
	}
	if err := preallocate(f, 1<<20); err != nil {
		t.Fatal(err)
	}
	if info, _ := f.Stat(); info.Size() != size {
		t.Fatalf("smaller preallocate cut the file to %d", info.Size())
	}
	if err := preallocate(f, size); err != nil { // already that size: no-op
		t.Fatal(err)
	}
}
