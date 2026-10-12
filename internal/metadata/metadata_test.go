package metadata

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCaptureApplyRoundtrip(t *testing.T) {
	// Create a temporary directory for testing
	tmpDir := t.TempDir()

	// Create a test file
	testFile := filepath.Join(tmpDir, "testfile.txt")
	if err := os.WriteFile(testFile, []byte("test content"), 0644); err != nil {
		t.Fatalf("failed to create test file: %v", err)
	}

	// Set specific permissions and timestamp
	expectedMode := os.FileMode(0755)
	expectedTime := time.Date(2024, 6, 15, 10, 30, 0, 0, time.UTC)

	if err := os.Chmod(testFile, expectedMode); err != nil {
		t.Fatalf("failed to set permissions: %v", err)
	}
	if err := os.Chtimes(testFile, expectedTime, expectedTime); err != nil {
		t.Fatalf("failed to set times: %v", err)
	}

	// Capture metadata
	meta, err := Capture(testFile)
	if err != nil {
		t.Fatalf("Capture failed: %v", err)
	}

	// Verify captured metadata
	if meta.Mode.Perm() != expectedMode {
		t.Errorf("captured mode = %o, want %o", meta.Mode.Perm(), expectedMode)
	}
	if !meta.ModTime.Equal(expectedTime) {
		t.Errorf("captured modtime = %v, want %v", meta.ModTime, expectedTime)
	}

	// Create another file to apply metadata to
	targetFile := filepath.Join(tmpDir, "targetfile.txt")
	if err := os.WriteFile(targetFile, []byte("target content"), 0600); err != nil {
		t.Fatalf("failed to create target file: %v", err)
	}

	// Apply metadata
	if err := Apply(targetFile, meta); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	// Verify applied metadata
	info, err := os.Stat(targetFile)
	if err != nil {
		t.Fatalf("failed to stat target file: %v", err)
	}

	if info.Mode().Perm() != expectedMode {
		t.Errorf("applied mode = %o, want %o", info.Mode().Perm(), expectedMode)
	}
	if !info.ModTime().Equal(expectedTime) {
		t.Errorf("applied modtime = %v, want %v", info.ModTime(), expectedTime)
	}
}

func TestApplyPermissions(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "permtest.txt")

	if err := os.WriteFile(testFile, []byte("test"), 0600); err != nil {
		t.Fatalf("failed to create test file: %v", err)
	}

	testCases := []struct {
		name     string
		mode     os.FileMode
		expected os.FileMode
	}{
		{"read-only", 0444, 0444},
		{"read-write", 0644, 0644},
		{"executable", 0755, 0755},
		{"all-permissions", 0777, 0777},
		{"minimal", 0400, 0400},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ApplyPermissions(testFile, tc.mode); err != nil {
				t.Fatalf("ApplyPermissions failed: %v", err)
			}

			info, err := os.Stat(testFile)
			if err != nil {
				t.Fatalf("failed to stat file: %v", err)
			}

			if info.Mode().Perm() != tc.expected {
				t.Errorf("mode = %o, want %o", info.Mode().Perm(), tc.expected)
			}
		})
	}
}

func TestApplyTimestamps(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "timetest.txt")

	if err := os.WriteFile(testFile, []byte("test"), 0644); err != nil {
		t.Fatalf("failed to create test file: %v", err)
	}

	testCases := []struct {
		name    string
		modTime time.Time
	}{
		{"recent", time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"past", time.Date(2000, 6, 15, 12, 30, 45, 0, time.UTC)},
		{"future", time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ApplyTimestamps(testFile, tc.modTime); err != nil {
				t.Fatalf("ApplyTimestamps failed: %v", err)
			}

			info, err := os.Stat(testFile)
			if err != nil {
				t.Fatalf("failed to stat file: %v", err)
			}

			if !info.ModTime().Equal(tc.modTime) {
				t.Errorf("modtime = %v, want %v", info.ModTime(), tc.modTime)
			}
		})
	}
}

func TestNormalizeMode(t *testing.T) {
	testCases := []struct {
		name     string
		input    os.FileMode
		expected os.FileMode
	}{
		{"regular-file", 0644, 0644},
		{"executable", 0755, 0755},
		{"directory", os.ModeDir | 0755, os.ModeDir | 0755},
		{"with-setuid", os.ModeSetuid | 0755, 0755},
		{"with-setgid", os.ModeSetgid | 0755, 0755},
		{"with-sticky", os.ModeSticky | 0755, 0755},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := NormalizeMode(tc.input)
			if result != tc.expected {
				t.Errorf("NormalizeMode(%o) = %o, want %o", tc.input, result, tc.expected)
			}
		})
	}
}

func TestDenormalizeMode(t *testing.T) {
	testCases := []struct {
		name     string
		mode     os.FileMode
		isDir    bool
		expected os.FileMode
	}{
		{"regular-file", 0644, false, 0644},
		{"executable", 0755, false, 0755},
		{"directory-readable", 0644, true, 0755},
		{"directory-all-read", 0444, true, 0555},
		{"directory-already-exec", 0755, true, 0755},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := DenormalizeMode(tc.mode, tc.isDir)
			if result != tc.expected {
				t.Errorf("DenormalizeMode(%o, %v) = %o, want %o", tc.mode, tc.isDir, result, tc.expected)
			}
		})
	}
}

func TestMakeExecutable(t *testing.T) {
	testCases := []struct {
		name     string
		input    os.FileMode
		expected os.FileMode
	}{
		{"user-read", 0400, 0500},
		{"user-read-write", 0600, 0700},
		{"all-read", 0444, 0555},
		{"standard-file", 0644, 0755},
		{"already-executable", 0755, 0755},
		{"no-read", 0000, 0000},
		{"group-read-only", 0040, 0050},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := MakeExecutable(tc.input)
			if result != tc.expected {
				t.Errorf("MakeExecutable(%o) = %o, want %o", tc.input, result, tc.expected)
			}
		})
	}
}

func TestCaptureNonexistent(t *testing.T) {
	_, err := Capture("/nonexistent/path/to/file.txt")
	if err == nil {
		t.Error("expected error for nonexistent file, got nil")
	}
	if !os.IsNotExist(err) {
		t.Errorf("expected IsNotExist error, got: %v", err)
	}
}

func TestApplyNonexistent(t *testing.T) {
	meta := &FileMeta{
		Mode:    0644,
		ModTime: time.Now(),
	}

	err := Apply("/nonexistent/path/to/file.txt", meta)
	if err == nil {
		t.Error("expected error for nonexistent file, got nil")
	}
}

func TestPermissionConstants(t *testing.T) {
	if ModeReadOnly != 0444 {
		t.Errorf("ModeReadOnly = %o, want 0444", ModeReadOnly)
	}
	if ModeReadWrite != 0644 {
		t.Errorf("ModeReadWrite = %o, want 0644", ModeReadWrite)
	}
	if ModeExecutable != 0755 {
		t.Errorf("ModeExecutable = %o, want 0755", ModeExecutable)
	}
	if ModeDirDefault != 0755 {
		t.Errorf("ModeDirDefault = %o, want 0755", ModeDirDefault)
	}
}

func TestDirectoryMetadata(t *testing.T) {
	tmpDir := t.TempDir()
	testDir := filepath.Join(tmpDir, "subdir")

	if err := os.Mkdir(testDir, 0755); err != nil {
		t.Fatalf("failed to create test directory: %v", err)
	}

	// Capture directory metadata
	meta, err := Capture(testDir)
	if err != nil {
		t.Fatalf("Capture failed for directory: %v", err)
	}

	if !meta.Mode.IsDir() {
		t.Error("expected Mode.IsDir() to be true for directory")
	}

	// Create another directory and apply metadata
	targetDir := filepath.Join(tmpDir, "targetdir")
	if err := os.Mkdir(targetDir, 0700); err != nil {
		t.Fatalf("failed to create target directory: %v", err)
	}

	if err := Apply(targetDir, meta); err != nil {
		t.Fatalf("Apply failed for directory: %v", err)
	}

	info, err := os.Stat(targetDir)
	if err != nil {
		t.Fatalf("failed to stat target directory: %v", err)
	}

	if info.Mode().Perm() != meta.Mode.Perm() {
		t.Errorf("applied mode = %o, want %o", info.Mode().Perm(), meta.Mode.Perm())
	}
}
