package state

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
)

// createTestManifest creates a manifest for testing
func createTestManifest() *manifest.Manifest {
	m := manifest.NewManifest()
	m.ChunkSize = 1024

	// File with 3 chunks
	m.AddFile(manifest.FileMeta{
		Path: "file1.txt",
		Size: 3000,
		Mode: 0644,
		Chunks: []manifest.ChunkMeta{
			{Index: 0, Offset: 0, Size: 1024, Hash: "hash0"},
			{Index: 1, Offset: 1024, Size: 1024, Hash: "hash1"},
			{Index: 2, Offset: 2048, Size: 952, Hash: "hash2"},
		},
	})

	// File with 2 chunks
	m.AddFile(manifest.FileMeta{
		Path: "file2.txt",
		Size: 2000,
		Mode: 0644,
		Chunks: []manifest.ChunkMeta{
			{Index: 0, Offset: 0, Size: 1024, Hash: "hash3"},
			{Index: 1, Offset: 1024, Size: 976, Hash: "hash4"},
		},
	})

	return m
}

func TestNewTransferState(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	if state.ManifestID != m.ID {
		t.Errorf("ManifestID = %q, want %q", state.ManifestID, m.ID)
	}

	if state.OutputDir != "/tmp/output" {
		t.Errorf("OutputDir = %q, want %q", state.OutputDir, "/tmp/output")
	}

	if state.TotalBytes != m.TotalSize {
		t.Errorf("TotalBytes = %d, want %d", state.TotalBytes, m.TotalSize)
	}

	if len(state.Files) != 2 {
		t.Fatalf("len(Files) = %d, want 2", len(state.Files))
	}

	// Check first file
	if state.Files[0].Path != "file1.txt" {
		t.Errorf("Files[0].Path = %q, want %q", state.Files[0].Path, "file1.txt")
	}
	if state.Files[0].TotalChunks != 3 {
		t.Errorf("Files[0].TotalChunks = %d, want 3", state.Files[0].TotalChunks)
	}
	if len(state.Files[0].Chunks) != 3 {
		t.Errorf("len(Files[0].Chunks) = %d, want 3", len(state.Files[0].Chunks))
	}

	// Check second file
	if state.Files[1].Path != "file2.txt" {
		t.Errorf("Files[1].Path = %q, want %q", state.Files[1].Path, "file2.txt")
	}
	if state.Files[1].TotalChunks != 2 {
		t.Errorf("Files[1].TotalChunks = %d, want 2", state.Files[1].TotalChunks)
	}

	// All chunks should be pending
	for fi, fs := range state.Files {
		for ci, status := range fs.Chunks {
			if status != ChunkPending {
				t.Errorf("Files[%d].Chunks[%d] = %d, want %d (ChunkPending)", fi, ci, status, ChunkPending)
			}
		}
	}
}

func TestMarkChunkReceived(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	state.MarkChunkReceived(0, 0, 1024)

	if state.Files[0].Chunks[0] != ChunkReceived {
		t.Errorf("Chunk status = %d, want %d (ChunkReceived)", state.Files[0].Chunks[0], ChunkReceived)
	}

	if state.Files[0].BytesReceived != 1024 {
		t.Errorf("File BytesReceived = %d, want 1024", state.Files[0].BytesReceived)
	}

	if state.BytesReceived != 1024 {
		t.Errorf("Total BytesReceived = %d, want 1024", state.BytesReceived)
	}

	// Marking again shouldn't double-count bytes
	state.MarkChunkReceived(0, 0, 1024)
	if state.BytesReceived != 1024 {
		t.Errorf("After double-mark, BytesReceived = %d, want 1024", state.BytesReceived)
	}
}

func TestMarkChunkVerified(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	state.MarkChunkReceived(0, 0, 1024)
	state.MarkChunkVerified(0, 0)

	if state.Files[0].Chunks[0] != ChunkVerified {
		t.Errorf("Chunk status = %d, want %d (ChunkVerified)", state.Files[0].Chunks[0], ChunkVerified)
	}
}

func TestMarkChunkFailed(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	state.MarkChunkReceived(0, 0, 1024)
	state.MarkChunkFailed(0, 0)

	if state.Files[0].Chunks[0] != ChunkFailed {
		t.Errorf("Chunk status = %d, want %d (ChunkFailed)", state.Files[0].Chunks[0], ChunkFailed)
	}
}

func TestMarkChunkInvalidIndices(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	// These should not panic
	state.MarkChunkReceived(-1, 0, 1024)
	state.MarkChunkReceived(100, 0, 1024)
	state.MarkChunkReceived(0, -1, 1024)
	state.MarkChunkReceived(0, 100, 1024)
	state.MarkChunkVerified(-1, 0)
	state.MarkChunkVerified(0, 100)
	state.MarkChunkFailed(-1, 0)
	state.MarkChunkFailed(0, 100)

	// State should be unchanged
	if state.BytesReceived != 0 {
		t.Errorf("BytesReceived = %d, want 0", state.BytesReceived)
	}
}

func TestGetPendingChunks(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	// Initially all 5 chunks should be pending
	pending := state.GetPendingChunks()
	if len(pending) != 5 {
		t.Errorf("Initial pending chunks = %d, want 5", len(pending))
	}

	// Mark some as received/verified
	state.MarkChunkReceived(0, 0, 1024)
	state.MarkChunkVerified(0, 0)
	state.MarkChunkReceived(0, 1, 1024)

	pending = state.GetPendingChunks()
	if len(pending) != 3 {
		t.Errorf("After marking 2 chunks, pending = %d, want 3", len(pending))
	}

	// Mark one as failed - should still be pending
	state.MarkChunkFailed(0, 2)
	pending = state.GetPendingChunks()
	if len(pending) != 3 {
		t.Errorf("After marking 1 failed, pending = %d, want 3", len(pending))
	}

	// Verify the failed chunk is in pending list
	found := false
	for _, c := range pending {
		if c.FileIndex == 0 && c.ChunkIndex == 2 {
			found = true
			break
		}
	}
	if !found {
		t.Error("Failed chunk not found in pending list")
	}
}

func TestGetReceivedChunks(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	// Initially no chunks received
	received := state.GetReceivedChunks()
	if len(received) != 0 {
		t.Errorf("Initial received chunks = %d, want 0", len(received))
	}

	// Mark some as received/verified
	state.MarkChunkReceived(0, 0, 1024)
	state.MarkChunkVerified(0, 0)
	state.MarkChunkReceived(0, 1, 1024)

	received = state.GetReceivedChunks()
	if len(received) != 2 {
		t.Errorf("After marking 2 chunks, received = %d, want 2", len(received))
	}
}

func TestIsComplete(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	if state.IsComplete() {
		t.Error("IsComplete() = true for new state, want false")
	}

	// Mark all chunks as verified
	for fi := range state.Files {
		for ci := range state.Files[fi].Chunks {
			state.MarkChunkReceived(fi, ci, 1000)
			state.MarkChunkVerified(fi, ci)
		}
	}

	if !state.IsComplete() {
		t.Error("IsComplete() = false after verifying all chunks, want true")
	}

	// Mark one as failed
	state.MarkChunkFailed(0, 0)
	if state.IsComplete() {
		t.Error("IsComplete() = true with failed chunk, want false")
	}
}

func TestProgress(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	// Initially 0%
	if p := state.Progress(); p != 0.0 {
		t.Errorf("Initial progress = %f, want 0.0", p)
	}

	// Receive half the bytes (TotalBytes = 5000)
	state.MarkChunkReceived(0, 0, 1024)
	state.MarkChunkReceived(0, 1, 1024)
	state.MarkChunkReceived(0, 2, 452) // Remaining for first file (3000 - 2048)

	expected := 2500.0 / 5000.0 * 100.0 // 50%
	if p := state.Progress(); p != expected {
		t.Errorf("Progress after receiving 2500 bytes = %f, want %f", p, expected)
	}
}

func TestProgressEmptyTransfer(t *testing.T) {
	m := manifest.NewManifest()
	// No files added - TotalSize = 0, no chunks
	state := NewTransferState(m, "/tmp/output")

	// With no bytes and no chunks, should be 100% complete
	if p := state.Progress(); p != 100.0 {
		t.Errorf("Progress for empty transfer = %f, want 100.0", p)
	}
}

func TestProgressZeroBytesWithChunks(t *testing.T) {
	m := manifest.NewManifest()
	// Add a file with chunks but 0 bytes (edge case)
	m.AddFile(manifest.FileMeta{
		Path: "empty.txt",
		Size: 0,
		Chunks: []manifest.ChunkMeta{
			{Index: 0, Offset: 0, Size: 0, Hash: "empty"},
		},
	})
	// TotalSize is 0
	state := NewTransferState(m, "/tmp/output")

	// Should use chunk-based progress
	if p := state.Progress(); p != 0.0 {
		t.Errorf("Initial progress = %f, want 0.0", p)
	}

	state.MarkChunkVerified(0, 0)
	if p := state.Progress(); p != 100.0 {
		t.Errorf("Progress after verifying = %f, want 100.0", p)
	}
}

// Test persistence

func TestStateFilePath(t *testing.T) {
	sf, err := NewStateFile("/tmp/output", "test-manifest-id")
	if err != nil {
		t.Fatalf("NewStateFile() error: %v", err)
	}
	expected := filepath.Join("/tmp/output", ".fetchy-state", "test-manifest-id.json")
	if sf.Path() != expected {
		t.Errorf("Path() = %q, want %q", sf.Path(), expected)
	}
}

func TestStateFile_RejectsPathTraversal(t *testing.T) {
	badIDs := []string{
		"../../etc/cron.d/backdoor",
		"../secret",
		"foo/bar",
		"",
		".hidden",
	}
	for _, id := range badIDs {
		_, err := NewStateFile("/tmp/output", id)
		if err == nil {
			t.Errorf("NewStateFile(%q) should have returned error for unsafe ID", id)
		}
	}
}

func TestStatePersistence(t *testing.T) {
	// Create temp directory
	tmpDir, err := os.MkdirTemp("", "fetchy-state-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	m := createTestManifest()
	state := NewTransferState(m, tmpDir)

	// Modify state
	state.MarkChunkReceived(0, 0, 1024)
	state.MarkChunkVerified(0, 0)
	state.MarkChunkReceived(0, 1, 1024)
	state.MarkChunkFailed(1, 0)

	sf, err := NewStateFile(tmpDir, m.ID)
	if err != nil {
		t.Fatalf("NewStateFile() error: %v", err)
	}

	// Save
	if err := sf.Save(state); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	if !sf.Exists() {
		t.Error("Exists() = false after Save, want true")
	}

	// Load
	loaded, err := sf.Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	// Verify loaded state matches
	if loaded.ManifestID != state.ManifestID {
		t.Errorf("Loaded ManifestID = %q, want %q", loaded.ManifestID, state.ManifestID)
	}

	if loaded.OutputDir != state.OutputDir {
		t.Errorf("Loaded OutputDir = %q, want %q", loaded.OutputDir, state.OutputDir)
	}

	if loaded.BytesReceived != state.BytesReceived {
		t.Errorf("Loaded BytesReceived = %d, want %d", loaded.BytesReceived, state.BytesReceived)
	}

	if len(loaded.Files) != len(state.Files) {
		t.Fatalf("Loaded Files length = %d, want %d", len(loaded.Files), len(state.Files))
	}

	// Check chunk statuses
	if loaded.Files[0].Chunks[0] != ChunkVerified {
		t.Errorf("Loaded Files[0].Chunks[0] = %d, want %d", loaded.Files[0].Chunks[0], ChunkVerified)
	}
	if loaded.Files[0].Chunks[1] != ChunkReceived {
		t.Errorf("Loaded Files[0].Chunks[1] = %d, want %d", loaded.Files[0].Chunks[1], ChunkReceived)
	}
	if loaded.Files[1].Chunks[0] != ChunkFailed {
		t.Errorf("Loaded Files[1].Chunks[0] = %d, want %d", loaded.Files[1].Chunks[0], ChunkFailed)
	}

	// Delete
	if err := sf.Delete(); err != nil {
		t.Fatalf("Delete() error: %v", err)
	}

	if sf.Exists() {
		t.Error("Exists() = true after Delete, want false")
	}
}

func TestLoadNonExistent(t *testing.T) {
	sf, err := NewStateFile("/tmp/nonexistent", "nonexistent-id")
	if err != nil {
		t.Fatalf("NewStateFile() error: %v", err)
	}

	_, err = sf.Load()
	if err != ErrStateNotFound {
		t.Errorf("Load() error = %v, want ErrStateNotFound", err)
	}
}

func TestDeleteNonExistent(t *testing.T) {
	sf, err := NewStateFile("/tmp/nonexistent", "nonexistent-id")
	if err != nil {
		t.Fatalf("NewStateFile() error: %v", err)
	}

	// Should not return error for non-existent file
	if err := sf.Delete(); err != nil {
		t.Errorf("Delete() error = %v, want nil", err)
	}
}

// Test thread safety

func TestConcurrentMarkChunkReceived(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	var wg sync.WaitGroup
	// Spawn multiple goroutines to mark the same chunk
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			state.MarkChunkReceived(0, 0, 1024)
		}()
	}
	wg.Wait()

	// Should only count bytes once
	if state.BytesReceived != 1024 {
		t.Errorf("BytesReceived = %d, want 1024 (no double counting)", state.BytesReceived)
	}
}

func TestConcurrentMixedOperations(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	var wg sync.WaitGroup

	// Multiple readers
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = state.GetPendingChunks()
			_ = state.GetReceivedChunks()
			_ = state.IsComplete()
			_ = state.Progress()
		}()
	}

	// Multiple writers
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			fileIdx := i % 2
			chunkIdx := i % 3
			state.MarkChunkReceived(fileIdx, chunkIdx, 100)
			state.MarkChunkVerified(fileIdx, chunkIdx)
		}(i)
	}

	wg.Wait()

	// Should not panic and state should be consistent
	_ = state.IsComplete()
	_ = state.Progress()
}

func TestLastUpdated(t *testing.T) {
	m := createTestManifest()
	state := NewTransferState(m, "/tmp/output")

	initial := state.LastUpdated

	// Small sleep to ensure time difference
	time.Sleep(10 * time.Millisecond)

	state.MarkChunkReceived(0, 0, 1024)

	if !state.LastUpdated.After(initial) {
		t.Error("LastUpdated not updated after MarkChunkReceived")
	}

	prev := state.LastUpdated
	time.Sleep(10 * time.Millisecond)
	state.MarkChunkVerified(0, 0)

	if !state.LastUpdated.After(prev) {
		t.Error("LastUpdated not updated after MarkChunkVerified")
	}

	prev = state.LastUpdated
	time.Sleep(10 * time.Millisecond)
	state.MarkChunkFailed(0, 1)

	if !state.LastUpdated.After(prev) {
		t.Error("LastUpdated not updated after MarkChunkFailed")
	}
}
