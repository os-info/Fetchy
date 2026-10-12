// Package chunk provides functionality for reading files in chunks with SHA256 hashing.
package chunk

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

// DefaultChunkSize is the default size for file chunks (64MB).
const DefaultChunkSize int64 = 64 * 1024 * 1024

// ChunkInfo contains metadata about a single chunk.
type ChunkInfo struct {
	// Index is the zero-based index of this chunk.
	Index int
	// Offset is the byte offset in the original file where this chunk starts.
	Offset int64
	// Size is the actual size of this chunk in bytes.
	Size int64
	// Hash is the SHA256 hash of the chunk data as a hex-encoded string.
	Hash string
}

// Chunker reads a file in configurable-sized chunks with SHA256 hashing.
// It is stream-based and does not load the entire file into memory.
type Chunker struct {
	file      *os.File
	chunkSize int64
	offset    int64
	index     int
	fileSize  int64
}

// NewChunker creates a new Chunker for the specified file.
// If chunkSize is <= 0, DefaultChunkSize (64MB) is used.
func NewChunker(filePath string, chunkSize int64) (*Chunker, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}

	// Get file size for bounds checking
	stat, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}

	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}

	return &Chunker{
		file:      file,
		chunkSize: chunkSize,
		offset:    0,
		index:     0,
		fileSize:  stat.Size(),
	}, nil
}

// Next returns the next chunk's info and data.
// Returns io.EOF when all chunks have been read.
// The returned byte slice is only valid until the next call to Next.
func (c *Chunker) Next() (*ChunkInfo, []byte, error) {
	// Check if we've read all data
	if c.offset >= c.fileSize {
		return nil, nil, io.EOF
	}

	// Calculate the size of this chunk
	remaining := c.fileSize - c.offset
	readSize := c.chunkSize
	if remaining < readSize {
		readSize = remaining
	}

	// Allocate buffer for this chunk
	data := make([]byte, readSize)

	// Read the chunk data
	n, err := io.ReadFull(c.file, data)
	if err != nil && err != io.ErrUnexpectedEOF {
		return nil, nil, err
	}

	// Handle case where we read less than expected (shouldn't happen with proper size calculation)
	if int64(n) < readSize {
		data = data[:n]
	}

	// Calculate SHA256 hash
	hash := sha256.Sum256(data)
	hashStr := hex.EncodeToString(hash[:])

	// Create chunk info
	info := &ChunkInfo{
		Index:  c.index,
		Offset: c.offset,
		Size:   int64(n),
		Hash:   hashStr,
	}

	// Update state for next iteration
	c.offset += int64(n)
	c.index++

	return info, data, nil
}

// Close closes the underlying file handle.
func (c *Chunker) Close() error {
	if c.file != nil {
		return c.file.Close()
	}
	return nil
}

// ChunkSize returns the configured chunk size.
func (c *Chunker) ChunkSize() int64 {
	return c.chunkSize
}

// FileSize returns the total size of the file being chunked.
func (c *Chunker) FileSize() int64 {
	return c.fileSize
}

// TotalChunks returns the total number of chunks for the file.
func (c *Chunker) TotalChunks() int {
	if c.fileSize == 0 {
		return 0
	}
	chunks := c.fileSize / c.chunkSize
	if c.fileSize%c.chunkSize != 0 {
		chunks++
	}
	return int(chunks)
}
