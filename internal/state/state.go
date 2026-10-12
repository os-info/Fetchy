// Package state provides transfer state tracking for resume support.
package state

import (
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
)

// ChunkStatus represents the status of a single chunk
type ChunkStatus uint8

const (
	ChunkPending  ChunkStatus = 0
	ChunkReceived ChunkStatus = 1
	ChunkVerified ChunkStatus = 2
	ChunkFailed   ChunkStatus = 3
)

// ChunkID identifies a specific chunk
type ChunkID struct {
	FileIndex  int `json:"file_index"`
	ChunkIndex int `json:"chunk_index"`
}

// FileState tracks the state of a single file's chunks
type FileState struct {
	Path          string        `json:"path"`
	TotalChunks   int           `json:"total_chunks"`
	Chunks        []ChunkStatus `json:"chunks"`
	BytesReceived int64         `json:"bytes_received"`
}

// TransferState tracks the complete state of a transfer
type TransferState struct {
	mu sync.RWMutex

	ManifestID    string      `json:"manifest_id"`
	OutputDir     string      `json:"output_dir"`
	StartedAt     time.Time   `json:"started_at"`
	LastUpdated   time.Time   `json:"last_updated"`
	Files         []FileState `json:"files"`
	TotalBytes    int64       `json:"total_bytes"`
	BytesReceived int64       `json:"bytes_received"`
}

// NewTransferState creates state from a manifest
func NewTransferState(m *manifest.Manifest, outputDir string) *TransferState {
	now := time.Now().UTC()
	state := &TransferState{
		ManifestID:  m.ID,
		OutputDir:   outputDir,
		StartedAt:   now,
		LastUpdated: now,
		Files:       make([]FileState, 0, len(m.Files)),
		TotalBytes:  m.TotalSize,
	}

	for _, f := range m.Files {
		numChunks := len(f.Chunks)
		fs := FileState{
			Path:        f.Path,
			TotalChunks: numChunks,
			Chunks:      make([]ChunkStatus, numChunks),
		}
		// All chunks start as ChunkPending (0), which is the default value
		state.Files = append(state.Files, fs)
	}

	return state
}

// MarkChunkReceived marks a chunk as received
func (s *TransferState) MarkChunkReceived(fileIndex, chunkIndex int, bytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if fileIndex < 0 || fileIndex >= len(s.Files) {
		return
	}
	fs := &s.Files[fileIndex]
	if chunkIndex < 0 || chunkIndex >= len(fs.Chunks) {
		return
	}

	// Only update if not already received/verified
	if fs.Chunks[chunkIndex] == ChunkPending || fs.Chunks[chunkIndex] == ChunkFailed {
		fs.Chunks[chunkIndex] = ChunkReceived
		fs.BytesReceived += bytes
		s.BytesReceived += bytes
	}
	s.LastUpdated = time.Now().UTC()
}

// MarkChunkVerified marks a chunk as verified (hash matched)
func (s *TransferState) MarkChunkVerified(fileIndex, chunkIndex int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if fileIndex < 0 || fileIndex >= len(s.Files) {
		return
	}
	fs := &s.Files[fileIndex]
	if chunkIndex < 0 || chunkIndex >= len(fs.Chunks) {
		return
	}

	fs.Chunks[chunkIndex] = ChunkVerified
	s.LastUpdated = time.Now().UTC()
}

// MarkChunkFailed marks a chunk as failed (will need re-transfer)
func (s *TransferState) MarkChunkFailed(fileIndex, chunkIndex int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if fileIndex < 0 || fileIndex >= len(s.Files) {
		return
	}
	fs := &s.Files[fileIndex]
	if chunkIndex < 0 || chunkIndex >= len(fs.Chunks) {
		return
	}

	// If chunk was received, subtract bytes since it failed
	if fs.Chunks[chunkIndex] == ChunkReceived {
		// Note: We don't track individual chunk sizes here, so bytes stay counted
		// The caller should handle byte accounting if needed
	}

	fs.Chunks[chunkIndex] = ChunkFailed
	s.LastUpdated = time.Now().UTC()
}

// GetPendingChunks returns list of chunks that haven't been received
func (s *TransferState) GetPendingChunks() []ChunkID {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var pending []ChunkID
	for fi, fs := range s.Files {
		for ci, status := range fs.Chunks {
			if status == ChunkPending || status == ChunkFailed {
				pending = append(pending, ChunkID{
					FileIndex:  fi,
					ChunkIndex: ci,
				})
			}
		}
	}
	return pending
}

// GetReceivedChunks returns list of chunks that have been received/verified
func (s *TransferState) GetReceivedChunks() []ChunkID {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var received []ChunkID
	for fi, fs := range s.Files {
		for ci, status := range fs.Chunks {
			if status == ChunkReceived || status == ChunkVerified {
				received = append(received, ChunkID{
					FileIndex:  fi,
					ChunkIndex: ci,
				})
			}
		}
	}
	return received
}

// IsComplete returns true if all chunks are verified
func (s *TransferState) IsComplete() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, fs := range s.Files {
		for _, status := range fs.Chunks {
			if status != ChunkVerified {
				return false
			}
		}
	}
	return true
}

// Progress returns completion percentage (0-100)
func (s *TransferState) Progress() float64 {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.TotalBytes == 0 {
		// If no bytes to transfer, check if there are any chunks
		totalChunks := 0
		verifiedChunks := 0
		for _, fs := range s.Files {
			totalChunks += fs.TotalChunks
			for _, status := range fs.Chunks {
				if status == ChunkVerified {
					verifiedChunks++
				}
			}
		}
		if totalChunks == 0 {
			return 100.0
		}
		return float64(verifiedChunks) / float64(totalChunks) * 100.0
	}

	return float64(s.BytesReceived) / float64(s.TotalBytes) * 100.0
}
