//go:build linux

package acquire

import (
	"crypto/rand"
	"io"
	"os"
	"strings"
	"testing"
)

func TestLinuxDiskReader_RejectsNonBlockDevice(t *testing.T) {
	// SECURITY: OpenDiskPath should reject non-block-device files (C2).
	f, err := os.CreateTemp("", "fake-disk-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())

	data := make([]byte, 1024)
	rand.Read(data)
	f.Write(data)
	f.Close()

	_, err = OpenDiskPath(f.Name(), int64(len(data)))
	if err == nil {
		t.Fatal("expected error for non-block-device, got nil")
	}
	if !strings.Contains(err.Error(), "not a block device") {
		t.Errorf("expected 'not a block device' error, got: %v", err)
	}
}

func TestLinuxDiskReader_ReadFakeDevice(t *testing.T) {
	// This test uses a regular file which is now rejected by OpenDiskPath.
	// Use the linuxDiskReader directly to test read logic.
	f, err := os.CreateTemp("", "fake-disk-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())

	// Write 1MB of random data
	data := make([]byte, 1024*1024)
	rand.Read(data)
	f.Write(data)
	f.Close()

	// Open directly (bypassing block-device check) to test read functionality
	file, err := os.OpenFile(f.Name(), os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	reader := &linuxDiskReader{
		file:      file,
		sizeBytes: int64(len(data)),
		readSize:  512,
		info: DiskInfo{
			Path:       f.Name(),
			SizeBytes:  int64(len(data)),
			SectorSize: 512,
		},
	}
	defer reader.Close()

	if reader.SizeBytes() != int64(len(data)) {
		t.Errorf("size mismatch: got %d, want %d", reader.SizeBytes(), len(data))
	}

	// Read all data
	buf := make([]byte, 4096)
	var totalRead int64
	for {
		n, err := reader.Read(buf)
		totalRead += int64(n)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read error: %v", err)
		}
	}

	if totalRead != int64(len(data)) {
		t.Errorf("read %d bytes, want %d", totalRead, len(data))
	}
}

func TestLuksDetected(t *testing.T) {
	for status, want := range map[string]bool{
		"LUKS encrypted":        true,
		"none detected":         false,
		"unknown (cannot open)": false,
		"unknown (cannot read)": false,
		"":                      false,
	} {
		if got := luksDetected(status); got != want {
			t.Errorf("luksDetected(%q) = %v, want %v", status, got, want)
		}
	}
}
