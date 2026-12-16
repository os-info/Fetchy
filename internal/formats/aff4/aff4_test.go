package aff4

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriter_BasicRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.aff4")

	w, err := NewWriter(path)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	// Write test data spanning multiple segments
	data := []byte(strings.Repeat("ABCDEFGH", 1024*1024)) // 8MB
	n, err := w.Write(data)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != len(data) {
		t.Errorf("Write returned %d, want %d", n, len(data))
	}

	w.SetMetadata("case_number", "TEST-001")
	w.SetMetadata("examiner", "J. Smith")

	if err := w.Finalize(); err != nil {
		t.Fatalf("Finalize: %v", err)
	}

	if w.BytesWritten() != int64(len(data)) {
		t.Errorf("BytesWritten = %d, want %d", w.BytesWritten(), len(data))
	}

	// Verify the ZIP container
	r, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("zip.OpenReader: %v", err)
	}
	defer r.Close()

	var hasContainerDesc, hasInfoTurtle bool
	var segmentCount int

	for _, f := range r.File {
		switch {
		case f.Name == "container.description":
			hasContainerDesc = true
		case f.Name == "information.turtle":
			hasInfoTurtle = true
		case strings.Contains(f.Name, "/0000"):
			segmentCount++
		}
	}

	if !hasContainerDesc {
		t.Error("missing container.description")
	}
	if !hasInfoTurtle {
		t.Error("missing information.turtle")
	}
	if segmentCount == 0 {
		t.Error("no data segments found")
	}
}

func TestWriter_AutoExtension(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "noext")

	w, err := NewWriter(path)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	w.Write([]byte("test"))
	w.Finalize()

	// Should have created noext.aff4
	if _, err := os.Stat(path + ".aff4"); err != nil {
		t.Errorf("expected file with .aff4 extension: %v", err)
	}
}

func TestWriter_EmptyFinalize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.aff4")

	w, err := NewWriter(path)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	// Finalize without writing any data should succeed
	if err := w.Finalize(); err != nil {
		t.Fatalf("Finalize: %v", err)
	}

	// Double finalize should be safe
	if err := w.Finalize(); err != nil {
		t.Fatalf("double Finalize: %v", err)
	}
}

func TestWriter_Metadata(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "meta.aff4")

	w, err := NewWriter(path)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	w.SetMetadata("case_number", "CASE-2026")
	w.SetMetadata("examiner", "Alice")
	w.SetMetadata("organization", "Forensics Inc")
	w.SetMetadata("device_model", "WDC WD10")
	w.SetMetadata("device_serial", "SN-12345")
	w.SetMetadata("notes", "Test acquisition")
	w.SetMetadata("acquire_date", "2026-03-06T15:00:00Z")

	w.Write([]byte("data"))
	if err := w.Finalize(); err != nil {
		t.Fatalf("Finalize: %v", err)
	}

	// Read back and check information.turtle contains our metadata
	r, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("zip.OpenReader: %v", err)
	}
	defer r.Close()

	for _, f := range r.File {
		if f.Name == "information.turtle" {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("Open information.turtle: %v", err)
			}
			buf := make([]byte, 4096)
			n, _ := rc.Read(buf)
			rc.Close()
			content := string(buf[:n])

			checks := []string{"CASE-2026", "Alice", "Forensics Inc", "WDC WD10", "SN-12345"}
			for _, check := range checks {
				if !strings.Contains(content, check) {
					t.Errorf("information.turtle missing %q", check)
				}
			}
			return
		}
	}
	t.Error("information.turtle not found in archive")
}

// The aff4:hash "sha256:" value must be the SHA-256 of the image bytes. It
// used to be the XOR of per-segment SHA-256 values.
func TestWriter_HashIsImageSHA256(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "h.aff4")
	w, err := NewWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	w.segmentSize = 4096 // several segments
	w.segBuf = make([]byte, w.segmentSize)
	data := make([]byte, 4096*5+123)
	for i := range data {
		data[i] = byte(i * 7)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Finalize(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var turtle []byte
	for _, f := range zr.File {
		if f.Name == "information.turtle" {
			rc, _ := f.Open()
			turtle, _ = io.ReadAll(rc)
			rc.Close()
		}
	}
	sum := sha256.Sum256(data)
	want := "sha256:" + hex.EncodeToString(sum[:])
	if !strings.Contains(string(turtle), want) {
		t.Fatalf("information.turtle lacks %s:\n%s", want, turtle)
	}
}
