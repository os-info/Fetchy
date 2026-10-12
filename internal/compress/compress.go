// Package compress provides compression and decompression functionality for file transfers.
package compress

import (
	"compress/gzip"
	"fmt"
	"io"

	"github.com/pierrec/lz4/v4"
)

// Type represents a compression algorithm
type Type uint8

const (
	// None indicates no compression
	None Type = 0
	// Gzip indicates gzip compression
	Gzip Type = 1
	// LZ4 indicates LZ4 compression (reserved for future use)
	LZ4 Type = 2
)

// String returns the string representation of the compression type
func (t Type) String() string {
	switch t {
	case None:
		return "none"
	case Gzip:
		return "gzip"
	case LZ4:
		return "lz4"
	default:
		return fmt.Sprintf("unknown(%d)", t)
	}
}

// ParseType parses a compression type string
func ParseType(s string) (Type, error) {
	switch s {
	case "none", "":
		return None, nil
	case "gzip":
		return Gzip, nil
	case "lz4":
		return LZ4, nil
	case "auto":
		return None, nil // auto is handled at a higher level
	default:
		return None, fmt.Errorf("unknown compression type: %s", s)
	}
}

// Compressor handles compression/decompression
type Compressor interface {
	// Compress wraps a writer to compress data written to it
	Compress(w io.Writer) (io.WriteCloser, error)
	// Decompress wraps a reader to decompress data read from it
	Decompress(r io.Reader) (io.ReadCloser, error)
	// Type returns the compression algorithm type
	Type() Type
}

// NewCompressor creates a compressor of the specified type
func NewCompressor(t Type) Compressor {
	switch t {
	case Gzip:
		return NewGzipCompressor(gzip.DefaultCompression)
	case LZ4:
		return &LZ4Compressor{}
	default:
		return &NoCompressor{}
	}
}

// GzipCompressor implements gzip compression
type GzipCompressor struct {
	level int // gzip.BestSpeed, gzip.DefaultCompression, etc.
}

// NewGzipCompressor creates a new gzip compressor with the specified compression level
func NewGzipCompressor(level int) *GzipCompressor {
	return &GzipCompressor{level: level}
}

// Compress wraps the writer with gzip compression
func (g *GzipCompressor) Compress(w io.Writer) (io.WriteCloser, error) {
	gw, err := gzip.NewWriterLevel(w, g.level)
	if err != nil {
		return nil, fmt.Errorf("failed to create gzip writer: %w", err)
	}
	return gw, nil
}

// Decompress wraps the reader with gzip decompression
func (g *GzipCompressor) Decompress(r io.Reader) (io.ReadCloser, error) {
	gr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("failed to create gzip reader: %w", err)
	}
	return gr, nil
}

// Type returns Gzip
func (g *GzipCompressor) Type() Type {
	return Gzip
}

// LZ4Compressor implements LZ4 compression
type LZ4Compressor struct{}

// Compress wraps the writer with LZ4 compression
func (l *LZ4Compressor) Compress(w io.Writer) (io.WriteCloser, error) {
	return lz4.NewWriter(w), nil
}

// Decompress wraps the reader with LZ4 decompression
func (l *LZ4Compressor) Decompress(r io.Reader) (io.ReadCloser, error) {
	return io.NopCloser(lz4.NewReader(r)), nil
}

// Type returns LZ4
func (l *LZ4Compressor) Type() Type {
	return LZ4
}

// NoCompressor is a pass-through (no compression)
type NoCompressor struct{}

// nopWriteCloser wraps a writer to add a no-op Close method
type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error { return nil }

// nopReadCloser wraps a reader to add a no-op Close method
type nopReadCloser struct {
	io.Reader
}

func (nopReadCloser) Close() error { return nil }

// Compress returns a pass-through writer
func (n *NoCompressor) Compress(w io.Writer) (io.WriteCloser, error) {
	return nopWriteCloser{w}, nil
}

// Decompress returns a pass-through reader
func (n *NoCompressor) Decompress(r io.Reader) (io.ReadCloser, error) {
	return nopReadCloser{r}, nil
}

// Type returns None
func (n *NoCompressor) Type() Type {
	return None
}
