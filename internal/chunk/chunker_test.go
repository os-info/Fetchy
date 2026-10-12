package chunk

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// createTestFile creates a temporary file with the specified size filled with deterministic data.
func createTestFile(t *testing.T, size int64) string {
	t.Helper()

	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "testfile")

	f, err := os.Create(tmpFile)
	if err != nil {
		t.Fatalf("failed to create test file: %v", err)
	}
	defer f.Close()

	// Write deterministic data (repeating pattern)
	const bufSize = 4096
	buf := make([]byte, bufSize)
	for i := range buf {
		buf[i] = byte(i % 256)
	}

	remaining := size
	for remaining > 0 {
		writeSize := int64(bufSize)
		if remaining < writeSize {
			writeSize = remaining
		}
		n, err := f.Write(buf[:writeSize])
		if err != nil {
			t.Fatalf("failed to write test data: %v", err)
		}
		remaining -= int64(n)
	}

	return tmpFile
}

// calculateExpectedHash calculates the SHA256 hash for deterministic test data.
func calculateExpectedHash(offset, size int64) string {
	data := make([]byte, size)
	const bufSize = 4096
	for i := int64(0); i < size; i++ {
		// The pattern repeats every 4096 bytes, and within each buffer it's i % 256
		data[i] = byte((offset + i) % bufSize % 256)
	}
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func TestChunker_SmallFile(t *testing.T) {
	// Test file smaller than chunk size
	const fileSize = 1024  // 1KB
	const chunkSize = 4096 // 4KB

	tmpFile := createTestFile(t, fileSize)

	chunker, err := NewChunker(tmpFile, chunkSize)
	if err != nil {
		t.Fatalf("NewChunker failed: %v", err)
	}
	defer chunker.Close()

	// Should get exactly one chunk
	info, data, err := chunker.Next()
	if err != nil {
		t.Fatalf("Next() failed: %v", err)
	}

	if info.Index != 0 {
		t.Errorf("expected index 0, got %d", info.Index)
	}
	if info.Offset != 0 {
		t.Errorf("expected offset 0, got %d", info.Offset)
	}
	if info.Size != fileSize {
		t.Errorf("expected size %d, got %d", fileSize, info.Size)
	}
	if len(data) != fileSize {
		t.Errorf("expected data length %d, got %d", fileSize, len(data))
	}
	if info.Hash == "" {
		t.Error("expected non-empty hash")
	}

	// Verify hash is correct
	expectedHash := sha256.Sum256(data)
	expectedHashStr := hex.EncodeToString(expectedHash[:])
	if info.Hash != expectedHashStr {
		t.Errorf("hash mismatch: expected %s, got %s", expectedHashStr, info.Hash)
	}

	// Next call should return EOF
	_, _, err = chunker.Next()
	if err != io.EOF {
		t.Errorf("expected io.EOF, got %v", err)
	}
}

func TestChunker_ExactChunkSize(t *testing.T) {
	// Test file that's exactly one chunk size
	const chunkSize = 4096
	const fileSize = chunkSize

	tmpFile := createTestFile(t, fileSize)

	chunker, err := NewChunker(tmpFile, chunkSize)
	if err != nil {
		t.Fatalf("NewChunker failed: %v", err)
	}
	defer chunker.Close()

	if chunker.TotalChunks() != 1 {
		t.Errorf("expected 1 total chunk, got %d", chunker.TotalChunks())
	}

	// Should get exactly one chunk
	info, data, err := chunker.Next()
	if err != nil {
		t.Fatalf("Next() failed: %v", err)
	}

	if info.Index != 0 {
		t.Errorf("expected index 0, got %d", info.Index)
	}
	if info.Size != chunkSize {
		t.Errorf("expected size %d, got %d", chunkSize, info.Size)
	}
	if len(data) != chunkSize {
		t.Errorf("expected data length %d, got %d", chunkSize, len(data))
	}

	// Next call should return EOF
	_, _, err = chunker.Next()
	if err != io.EOF {
		t.Errorf("expected io.EOF, got %v", err)
	}
}

func TestChunker_MultipleChunks(t *testing.T) {
	// Test file that spans multiple chunks
	const chunkSize = 1024
	const fileSize = 3*chunkSize + 512 // 3.5 chunks

	tmpFile := createTestFile(t, fileSize)

	chunker, err := NewChunker(tmpFile, chunkSize)
	if err != nil {
		t.Fatalf("NewChunker failed: %v", err)
	}
	defer chunker.Close()

	expectedChunks := 4 // 3 full chunks + 1 partial
	if chunker.TotalChunks() != expectedChunks {
		t.Errorf("expected %d total chunks, got %d", expectedChunks, chunker.TotalChunks())
	}

	var chunks []*ChunkInfo
	var totalSize int64

	for {
		info, data, err := chunker.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Next() failed: %v", err)
		}

		// Verify data length matches info.Size
		if int64(len(data)) != info.Size {
			t.Errorf("chunk %d: data length %d != info.Size %d", info.Index, len(data), info.Size)
		}

		// Verify hash
		expectedHash := sha256.Sum256(data)
		expectedHashStr := hex.EncodeToString(expectedHash[:])
		if info.Hash != expectedHashStr {
			t.Errorf("chunk %d: hash mismatch", info.Index)
		}

		chunks = append(chunks, info)
		totalSize += info.Size
	}

	if len(chunks) != expectedChunks {
		t.Errorf("expected %d chunks, got %d", expectedChunks, len(chunks))
	}

	if totalSize != fileSize {
		t.Errorf("total size mismatch: expected %d, got %d", fileSize, totalSize)
	}

	// Verify chunk indices and offsets
	for i, chunk := range chunks {
		if chunk.Index != i {
			t.Errorf("chunk %d: expected index %d, got %d", i, i, chunk.Index)
		}
		expectedOffset := int64(i) * chunkSize
		if chunk.Offset != expectedOffset {
			t.Errorf("chunk %d: expected offset %d, got %d", i, expectedOffset, chunk.Offset)
		}
	}

	// Last chunk should be smaller
	lastChunk := chunks[len(chunks)-1]
	if lastChunk.Size != 512 {
		t.Errorf("last chunk: expected size 512, got %d", lastChunk.Size)
	}
}

func TestChunker_HashConsistency(t *testing.T) {
	// Test that same file produces same hashes
	const chunkSize = 1024
	const fileSize = 2*chunkSize + 100

	tmpFile := createTestFile(t, fileSize)

	// Read file twice and compare hashes
	var hashes1 []string
	var hashes2 []string

	// First read
	chunker1, err := NewChunker(tmpFile, chunkSize)
	if err != nil {
		t.Fatalf("NewChunker failed: %v", err)
	}
	for {
		info, _, err := chunker1.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Next() failed: %v", err)
		}
		hashes1 = append(hashes1, info.Hash)
	}
	chunker1.Close()

	// Second read
	chunker2, err := NewChunker(tmpFile, chunkSize)
	if err != nil {
		t.Fatalf("NewChunker failed: %v", err)
	}
	for {
		info, _, err := chunker2.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Next() failed: %v", err)
		}
		hashes2 = append(hashes2, info.Hash)
	}
	chunker2.Close()

	// Compare hashes
	if len(hashes1) != len(hashes2) {
		t.Fatalf("different number of chunks: %d vs %d", len(hashes1), len(hashes2))
	}

	for i := range hashes1 {
		if hashes1[i] != hashes2[i] {
			t.Errorf("chunk %d: hash mismatch between reads: %s vs %s", i, hashes1[i], hashes2[i])
		}
	}
}

func TestChunker_DefaultChunkSize(t *testing.T) {
	// Test that passing 0 or negative chunk size uses default
	tmpFile := createTestFile(t, 100)

	chunker, err := NewChunker(tmpFile, 0)
	if err != nil {
		t.Fatalf("NewChunker failed: %v", err)
	}
	defer chunker.Close()

	if chunker.ChunkSize() != DefaultChunkSize {
		t.Errorf("expected default chunk size %d, got %d", DefaultChunkSize, chunker.ChunkSize())
	}

	chunker2, err := NewChunker(tmpFile, -100)
	if err != nil {
		t.Fatalf("NewChunker failed: %v", err)
	}
	defer chunker2.Close()

	if chunker2.ChunkSize() != DefaultChunkSize {
		t.Errorf("expected default chunk size %d, got %d", DefaultChunkSize, chunker2.ChunkSize())
	}
}

func TestChunker_EmptyFile(t *testing.T) {
	// Test empty file
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "empty")

	f, err := os.Create(tmpFile)
	if err != nil {
		t.Fatalf("failed to create empty file: %v", err)
	}
	f.Close()

	chunker, err := NewChunker(tmpFile, 1024)
	if err != nil {
		t.Fatalf("NewChunker failed: %v", err)
	}
	defer chunker.Close()

	if chunker.FileSize() != 0 {
		t.Errorf("expected file size 0, got %d", chunker.FileSize())
	}

	if chunker.TotalChunks() != 0 {
		t.Errorf("expected 0 total chunks, got %d", chunker.TotalChunks())
	}

	// Should return EOF immediately
	_, _, err = chunker.Next()
	if err != io.EOF {
		t.Errorf("expected io.EOF for empty file, got %v", err)
	}
}

func TestChunker_NonExistentFile(t *testing.T) {
	_, err := NewChunker("/nonexistent/path/to/file", 1024)
	if err == nil {
		t.Error("expected error for non-existent file")
	}
}

func TestChunker_FileSize(t *testing.T) {
	const fileSize = 12345

	tmpFile := createTestFile(t, fileSize)

	chunker, err := NewChunker(tmpFile, 1024)
	if err != nil {
		t.Fatalf("NewChunker failed: %v", err)
	}
	defer chunker.Close()

	if chunker.FileSize() != fileSize {
		t.Errorf("expected file size %d, got %d", fileSize, chunker.FileSize())
	}
}
