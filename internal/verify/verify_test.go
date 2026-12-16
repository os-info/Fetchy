package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
)

// createTestFile creates a file with the given content and returns its hash.
func createTestFile(t *testing.T, path string, content []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("failed to create directory: %v", err)
	}
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatalf("failed to write file: %v", err)
	}
	hash := sha256.Sum256(content)
	return hex.EncodeToString(hash[:])
}

// createTestManifest creates a manifest with the given files.
func createTestManifest(files []manifest.FileMeta) *manifest.Manifest {
	m := manifest.NewManifest()
	m.ChunkSize = 1024
	for _, f := range files {
		m.AddFile(f)
	}
	return m
}

func TestVerifyCorrectFiles(t *testing.T) {
	// Create temp directory
	tmpDir, err := os.MkdirTemp("", "verify-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create test files
	content1 := []byte("hello world")
	content2 := []byte("test file content here")

	hash1 := createTestFile(t, filepath.Join(tmpDir, "file1.txt"), content1)
	hash2 := createTestFile(t, filepath.Join(tmpDir, "subdir/file2.txt"), content2)

	// Create directory entry
	if err := os.MkdirAll(filepath.Join(tmpDir, "emptydir"), 0755); err != nil {
		t.Fatalf("failed to create emptydir: %v", err)
	}

	// Create manifest
	m := createTestManifest([]manifest.FileMeta{
		{
			Path:    "file1.txt",
			Size:    int64(len(content1)),
			Mode:    0644,
			ModTime: time.Now(),
			IsDir:   false,
			Chunks: []manifest.ChunkMeta{
				{Index: 0, Offset: 0, Size: int64(len(content1)), Hash: hash1},
			},
		},
		{
			Path:    "subdir/file2.txt",
			Size:    int64(len(content2)),
			Mode:    0644,
			ModTime: time.Now(),
			IsDir:   false,
			Chunks: []manifest.ChunkMeta{
				{Index: 0, Offset: 0, Size: int64(len(content2)), Hash: hash2},
			},
		},
		{
			Path:    "emptydir",
			Size:    0,
			Mode:    0755,
			ModTime: time.Now(),
			IsDir:   true,
		},
	})

	// Verify
	verifier := NewVerifier(m, tmpDir)
	results, err := verifier.Verify()
	if err != nil {
		t.Fatalf("Verify() error: %v", err)
	}

	if results.TotalFiles != 3 {
		t.Errorf("TotalFiles = %d, want 3", results.TotalFiles)
	}
	if results.FilesOK != 3 {
		t.Errorf("FilesOK = %d, want 3", results.FilesOK)
	}
	if results.FilesMissing != 0 {
		t.Errorf("FilesMissing = %d, want 0", results.FilesMissing)
	}
	if results.FilesCorrupt != 0 {
		t.Errorf("FilesCorrupt = %d, want 0", results.FilesCorrupt)
	}

	// Check individual results
	for _, r := range results.FileResults {
		if r.Status != StatusOK {
			t.Errorf("file %q status = %v, want OK", r.Path, r.Status)
		}
	}
}

func TestVerifyMissingFiles(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "verify-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create only one of two expected files
	content1 := []byte("existing file")
	hash1 := createTestFile(t, filepath.Join(tmpDir, "exists.txt"), content1)

	// Manifest expects two files
	m := createTestManifest([]manifest.FileMeta{
		{
			Path:    "exists.txt",
			Size:    int64(len(content1)),
			Mode:    0644,
			ModTime: time.Now(),
			IsDir:   false,
			Chunks: []manifest.ChunkMeta{
				{Index: 0, Offset: 0, Size: int64(len(content1)), Hash: hash1},
			},
		},
		{
			Path:    "missing.txt",
			Size:    100,
			Mode:    0644,
			ModTime: time.Now(),
			IsDir:   false,
			Chunks: []manifest.ChunkMeta{
				{Index: 0, Offset: 0, Size: 100, Hash: "0000000000000000000000000000000000000000000000000000000000000000"},
			},
		},
	})

	verifier := NewVerifier(m, tmpDir)
	results, err := verifier.Verify()
	if err != nil {
		t.Fatalf("Verify() error: %v", err)
	}

	if results.FilesOK != 1 {
		t.Errorf("FilesOK = %d, want 1", results.FilesOK)
	}
	if results.FilesMissing != 1 {
		t.Errorf("FilesMissing = %d, want 1", results.FilesMissing)
	}

	// Check the missing file result
	var missingResult *FileResult
	for i, r := range results.FileResults {
		if r.Path == "missing.txt" {
			missingResult = &results.FileResults[i]
			break
		}
	}

	if missingResult == nil {
		t.Fatal("missing.txt result not found")
	}
	if missingResult.Status != StatusMissing {
		t.Errorf("missing.txt status = %v, want Missing", missingResult.Status)
	}
}

func TestVerifySizeMismatch(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "verify-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create file with different size than manifest expects
	actualContent := []byte("short")
	createTestFile(t, filepath.Join(tmpDir, "file.txt"), actualContent)

	// Manifest expects larger file
	m := createTestManifest([]manifest.FileMeta{
		{
			Path:    "file.txt",
			Size:    1000, // Expected size differs from actual
			Mode:    0644,
			ModTime: time.Now(),
			IsDir:   false,
			Chunks: []manifest.ChunkMeta{
				{Index: 0, Offset: 0, Size: 1000, Hash: "0000000000000000000000000000000000000000000000000000000000000000"},
			},
		},
	})

	verifier := NewVerifier(m, tmpDir)
	results, err := verifier.Verify()
	if err != nil {
		t.Fatalf("Verify() error: %v", err)
	}

	if results.FilesOK != 0 {
		t.Errorf("FilesOK = %d, want 0", results.FilesOK)
	}
	if results.FilesCorrupt != 1 {
		t.Errorf("FilesCorrupt = %d, want 1", results.FilesCorrupt)
	}

	if len(results.FileResults) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results.FileResults))
	}

	result := results.FileResults[0]
	if result.Status != StatusSizeMismatch {
		t.Errorf("status = %v, want SizeMismatch", result.Status)
	}
	if result.ExpectedSize != 1000 {
		t.Errorf("ExpectedSize = %d, want 1000", result.ExpectedSize)
	}
	if result.ActualSize != int64(len(actualContent)) {
		t.Errorf("ActualSize = %d, want %d", result.ActualSize, len(actualContent))
	}
}

func TestVerifyHashMismatch(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "verify-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create file with correct size but wrong content
	content := []byte("correct size content!") // 21 bytes
	createTestFile(t, filepath.Join(tmpDir, "file.txt"), content)

	// Wrong hash in manifest
	wrongHash := "0000000000000000000000000000000000000000000000000000000000000000"

	m := createTestManifest([]manifest.FileMeta{
		{
			Path:    "file.txt",
			Size:    int64(len(content)),
			Mode:    0644,
			ModTime: time.Now(),
			IsDir:   false,
			Chunks: []manifest.ChunkMeta{
				{Index: 0, Offset: 0, Size: int64(len(content)), Hash: wrongHash},
			},
		},
	})

	verifier := NewVerifier(m, tmpDir)
	results, err := verifier.Verify()
	if err != nil {
		t.Fatalf("Verify() error: %v", err)
	}

	if results.FilesOK != 0 {
		t.Errorf("FilesOK = %d, want 0", results.FilesOK)
	}
	if results.FilesCorrupt != 1 {
		t.Errorf("FilesCorrupt = %d, want 1", results.FilesCorrupt)
	}

	result := results.FileResults[0]
	if result.Status != StatusHashMismatch {
		t.Errorf("status = %v, want HashMismatch", result.Status)
	}
	if len(result.MismatchChunks) != 1 {
		t.Errorf("MismatchChunks = %v, want [0]", result.MismatchChunks)
	}
	if len(result.MismatchChunks) > 0 && result.MismatchChunks[0] != 0 {
		t.Errorf("MismatchChunks[0] = %d, want 0", result.MismatchChunks[0])
	}
}

func TestVerifyMultipleChunks(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "verify-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create file with multiple chunks
	chunk1 := []byte("first chunk data!")
	chunk2 := []byte("second chunk data")
	chunk3 := []byte("third!")
	content := append(append(chunk1, chunk2...), chunk3...)

	createTestFile(t, filepath.Join(tmpDir, "multifile.txt"), content)

	// Calculate correct hashes
	hash1 := sha256.Sum256(chunk1)
	hash3 := sha256.Sum256(chunk3)

	// Use wrong hash for chunk 2 (intentionally wrong to test detection)
	wrongHash2 := "0000000000000000000000000000000000000000000000000000000000000000"

	m := createTestManifest([]manifest.FileMeta{
		{
			Path:    "multifile.txt",
			Size:    int64(len(content)),
			Mode:    0644,
			ModTime: time.Now(),
			IsDir:   false,
			Chunks: []manifest.ChunkMeta{
				{Index: 0, Offset: 0, Size: int64(len(chunk1)), Hash: hex.EncodeToString(hash1[:])},
				{Index: 1, Offset: int64(len(chunk1)), Size: int64(len(chunk2)), Hash: wrongHash2},
				{Index: 2, Offset: int64(len(chunk1) + len(chunk2)), Size: int64(len(chunk3)), Hash: hex.EncodeToString(hash3[:])},
			},
		},
	})

	verifier := NewVerifier(m, tmpDir)
	results, err := verifier.Verify()
	if err != nil {
		t.Fatalf("Verify() error: %v", err)
	}

	if results.FilesCorrupt != 1 {
		t.Errorf("FilesCorrupt = %d, want 1", results.FilesCorrupt)
	}

	result := results.FileResults[0]
	if result.Status != StatusHashMismatch {
		t.Errorf("status = %v, want HashMismatch", result.Status)
	}
	if len(result.MismatchChunks) != 1 {
		t.Errorf("MismatchChunks length = %d, want 1", len(result.MismatchChunks))
	}
	if len(result.MismatchChunks) > 0 && result.MismatchChunks[0] != 1 {
		t.Errorf("MismatchChunks[0] = %d, want 1 (second chunk)", result.MismatchChunks[0])
	}
}

func TestVerifyExtraFiles(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "verify-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create expected file
	content := []byte("expected content")
	hash := createTestFile(t, filepath.Join(tmpDir, "expected.txt"), content)

	// Create extra file not in manifest
	createTestFile(t, filepath.Join(tmpDir, "extra.txt"), []byte("extra"))
	createTestFile(t, filepath.Join(tmpDir, "subdir/another.txt"), []byte("another"))

	// Manifest only knows about expected.txt
	m := createTestManifest([]manifest.FileMeta{
		{
			Path:    "expected.txt",
			Size:    int64(len(content)),
			Mode:    0644,
			ModTime: time.Now(),
			IsDir:   false,
			Chunks: []manifest.ChunkMeta{
				{Index: 0, Offset: 0, Size: int64(len(content)), Hash: hash},
			},
		},
	})

	verifier := NewVerifier(m, tmpDir)
	results, err := verifier.Verify()
	if err != nil {
		t.Fatalf("Verify() error: %v", err)
	}

	if results.FilesOK != 1 {
		t.Errorf("FilesOK = %d, want 1", results.FilesOK)
	}

	// Should have found extra files
	if len(results.ExtraFiles) < 2 {
		t.Errorf("ExtraFiles = %v, expected at least 2 extra files", results.ExtraFiles)
	}

	// Check that extra.txt is in the list
	hasExtra := false
	for _, f := range results.ExtraFiles {
		if f == "extra.txt" {
			hasExtra = true
			break
		}
	}
	if !hasExtra {
		t.Errorf("ExtraFiles %v does not contain 'extra.txt'", results.ExtraFiles)
	}
}

func TestVerifyEmptyFile(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "verify-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Size-0 files have no chunks; matching size is OK. Non-empty
	// files with no hashes are TestVerifyEmptyChunksNoDigest (L-10).
	createTestFile(t, filepath.Join(tmpDir, "empty.txt"), []byte{})

	m := createTestManifest([]manifest.FileMeta{
		{
			Path:    "empty.txt",
			Size:    0,
			Mode:    0644,
			ModTime: time.Now(),
			IsDir:   false,
			Chunks:  []manifest.ChunkMeta{},
		},
	})

	verifier := NewVerifier(m, tmpDir)
	results, err := verifier.Verify()
	if err != nil {
		t.Fatalf("Verify() error: %v", err)
	}

	if results.FilesOK != 1 {
		t.Errorf("FilesOK = %d, want 1", results.FilesOK)
	}
	if results.FileResults[0].Status != StatusOK {
		t.Errorf("status = %v, want OK", results.FileResults[0].Status)
	}
}

func TestVerifyEmptyFileWithDigest(t *testing.T) {
	tmpDir := t.TempDir()
	sum := createTestFile(t, filepath.Join(tmpDir, "empty.txt"), []byte{})
	m := createTestManifest([]manifest.FileMeta{
		{
			Path: "empty.txt",
			Size: 0,
			DestDigest: &hash.FileDigest{
				Path:  "empty.txt",
				Bytes: 0,
				Algos: map[string]string{hash.AlgoSHA256: sum},
			},
		},
	})
	results, err := NewVerifier(m, tmpDir).Verify()
	if err != nil {
		t.Fatal(err)
	}
	if results.FilesOK != 1 {
		t.Fatalf("FilesOK=%d want 1", results.FilesOK)
	}
}

func TestVerifyEmptyChunksNoDigest(t *testing.T) {
	tmpDir := t.TempDir()
	content := []byte("has size but no hashes")
	createTestFile(t, filepath.Join(tmpDir, "file.txt"), content)
	m := createTestManifest([]manifest.FileMeta{
		{
			Path:   "file.txt",
			Size:   int64(len(content)),
			Chunks: nil,
		},
	})
	results, err := NewVerifier(m, tmpDir).Verify()
	if err != nil {
		t.Fatal(err)
	}
	if results.FilesError != 1 {
		t.Fatalf("FilesError=%d want 1", results.FilesError)
	}
	if results.FileResults[0].Status != StatusError {
		t.Fatalf("status=%v want Error", results.FileResults[0].Status)
	}
}

func TestVerifySymlinkEscapes(t *testing.T) {
	tmpDir := t.TempDir()
	outside := t.TempDir()
	content := []byte("secret")
	outFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outFile, content, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outFile, filepath.Join(tmpDir, "file.txt")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	sum := sha256.Sum256(content)
	m := createTestManifest([]manifest.FileMeta{
		{
			Path: "file.txt",
			Size: int64(len(content)),
			Chunks: []manifest.ChunkMeta{
				{Index: 0, Offset: 0, Size: int64(len(content)), Hash: hex.EncodeToString(sum[:])},
			},
		},
	})
	results, err := NewVerifier(m, tmpDir).Verify()
	if err != nil {
		t.Fatal(err)
	}
	if results.FilesError != 1 {
		t.Fatalf("FilesError=%d want 1 (symlink escape)", results.FilesError)
	}
}

func TestVerifyWithProgress(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "verify-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	content := []byte("test content for progress")
	hash := createTestFile(t, filepath.Join(tmpDir, "file.txt"), content)

	m := createTestManifest([]manifest.FileMeta{
		{
			Path:    "file.txt",
			Size:    int64(len(content)),
			Mode:    0644,
			ModTime: time.Now(),
			IsDir:   false,
			Chunks: []manifest.ChunkMeta{
				{Index: 0, Offset: 0, Size: int64(len(content)), Hash: hash},
			},
		},
	})

	var progressCalls int
	var lastFile string
	var lastBytesVerified int64

	verifier := NewVerifier(m, tmpDir)
	results, err := verifier.VerifyWithProgress(func(currentFile string, bytesVerified, totalBytes int64) {
		progressCalls++
		lastFile = currentFile
		lastBytesVerified = bytesVerified
	})
	if err != nil {
		t.Fatalf("VerifyWithProgress() error: %v", err)
	}

	if results.FilesOK != 1 {
		t.Errorf("FilesOK = %d, want 1", results.FilesOK)
	}
	if progressCalls != 1 {
		t.Errorf("progressCalls = %d, want 1", progressCalls)
	}
	if lastFile != "file.txt" {
		t.Errorf("lastFile = %q, want 'file.txt'", lastFile)
	}
	if lastBytesVerified != int64(len(content)) {
		t.Errorf("lastBytesVerified = %d, want %d", lastBytesVerified, len(content))
	}
}

func TestVerifyFileIndexOutOfRange(t *testing.T) {
	m := createTestManifest([]manifest.FileMeta{
		{
			Path:  "file.txt",
			Size:  100,
			IsDir: false,
		},
	})

	verifier := NewVerifier(m, "/tmp")

	_, err := verifier.VerifyFile(-1)
	if err == nil {
		t.Error("expected error for negative index")
	}

	_, err = verifier.VerifyFile(100)
	if err == nil {
		t.Error("expected error for out of range index")
	}
}

func TestVerifyWholeFileDigest(t *testing.T) {
	tmpDir := t.TempDir()
	content := []byte("forensic whole file")
	sum := createTestFile(t, filepath.Join(tmpDir, "file.txt"), content)
	m := createTestManifest([]manifest.FileMeta{
		{
			Path: "file.txt",
			Size: int64(len(content)),
			DestDigest: &hash.FileDigest{
				Path:  "file.txt",
				Bytes: int64(len(content)),
				Algos: map[string]string{hash.AlgoSHA256: sum},
			},
		},
	})
	results, err := NewVerifier(m, tmpDir).Verify()
	if err != nil {
		t.Fatal(err)
	}
	if results.FilesOK != 1 {
		t.Fatalf("FilesOK=%d", results.FilesOK)
	}
	m.Files[0].DestDigest.Algos[hash.AlgoSHA256] = strings.Repeat("0", 64)
	results, err = NewVerifier(m, tmpDir).Verify()
	if err != nil {
		t.Fatal(err)
	}
	if results.FilesCorrupt != 1 {
		t.Fatalf("FilesCorrupt=%d want 1", results.FilesCorrupt)
	}
}

func TestStatusString(t *testing.T) {
	tests := []struct {
		status Status
		want   string
	}{
		{StatusOK, "OK"},
		{StatusMissing, "Missing"},
		{StatusSizeMismatch, "Size mismatch"},
		{StatusHashMismatch, "Hash mismatch"},
		{StatusError, "Error"},
		{Status(99), "Unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.status.String(); got != tt.want {
				t.Errorf("Status.String() = %q, want %q", got, tt.want)
			}
		})
	}
}

// The receiver's .fetchy-state (manifests, bitfields, transfers.jsonl) sits
// next to the evidence and must not be reported as extra files.
func TestVerifyIgnoresFetchyState(t *testing.T) {
	tmpDir := t.TempDir()
	content := []byte("expected content")
	hash := createTestFile(t, filepath.Join(tmpDir, "sub", "expected.txt"), content)
	createTestFile(t, filepath.Join(tmpDir, ".fetchy-state", "x.manifest.json"), []byte("{}"))
	createTestFile(t, filepath.Join(tmpDir, ".fetchy-state", "transfers.jsonl"), []byte("{}\n"))

	m := createTestManifest([]manifest.FileMeta{{
		Path: "sub/expected.txt", Size: int64(len(content)), Mode: 0644, ModTime: time.Now(),
		Chunks: []manifest.ChunkMeta{{Index: 0, Offset: 0, Size: int64(len(content)), Hash: hash}},
	}})
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	results, err := NewVerifier(m, tmpDir).Verify()
	if err != nil {
		t.Fatal(err)
	}
	if results.FilesOK != 1 {
		t.Fatalf("FilesOK = %d, want 1", results.FilesOK)
	}
	for _, f := range results.ExtraFiles {
		if f == "sub" {
			continue
		}
		t.Errorf("unexpected extra file %q", f)
	}
}
