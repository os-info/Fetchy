package acquire

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMemoryAcquisition_RejectsNonDevPath(t *testing.T) {
	// SECURITY: Verify that non-/dev/ paths are rejected (C3).
	tmpDir := t.TempDir()
	fakePath := filepath.Join(tmpDir, "not-a-device")
	os.WriteFile(fakePath, []byte("data"), 0644)
	outputPath := filepath.Join(tmpDir, "out.raw")

	_, err := AcquireMemoryFromPath(fakePath, outputPath)
	if err == nil {
		t.Fatal("expected error for non-/dev/ path, got nil")
	}
	if !contains(err.Error(), "must be under /dev/") {
		t.Errorf("expected '/dev/' validation error, got: %v", err)
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsHelper(s, substr))
}

func containsHelper(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestMemoryAcquisition_FakeDevice(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a fake memory device (just a small file)
	fakeMemPath := filepath.Join(tmpDir, "fake-mem")
	fakeData := make([]byte, 4096)
	for i := range fakeData {
		fakeData[i] = byte(i % 256)
	}
	os.WriteFile(fakeMemPath, fakeData, 0644)

	outputPath := filepath.Join(tmpDir, "memory.raw")

	// Enable test bypass for device validation
	skipDeviceValidation = true
	defer func() { skipDeviceValidation = false }()

	info, err := AcquireMemoryFromPath(fakeMemPath, outputPath)
	if err != nil {
		t.Fatal(err)
	}

	if info.BytesDumped != int64(len(fakeData)) {
		t.Errorf("bytes dumped = %d, want %d", info.BytesDumped, len(fakeData))
	}

	// Verify output
	output, _ := os.ReadFile(outputPath)
	if len(output) != len(fakeData) {
		t.Errorf("output size = %d, want %d", len(output), len(fakeData))
	}
}
