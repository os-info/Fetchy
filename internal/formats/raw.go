package formats

import (
	"fmt"
	"os"
)

// RawWriter writes forensic image data as a single raw file.
type RawWriter struct {
	file    *os.File
	written int64
}

// NewRawWriter creates a new raw format writer.
func NewRawWriter(path string) (*RawWriter, error) {
	// SECURITY: Forensic images contain sensitive data — restrict permissions (M8).
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to create raw output: %w", err)
	}
	return &RawWriter{file: f}, nil
}

func (w *RawWriter) Write(p []byte) (int, error) {
	n, err := w.file.Write(p)
	w.written += int64(n)
	return n, err
}

// SetMetadata is a no-op for raw format (no metadata support).
func (w *RawWriter) SetMetadata(key, value string) {}

func (w *RawWriter) Finalize() error {
	if err := w.file.Sync(); err != nil {
		w.file.Close()
		return err
	}
	return w.file.Close()
}

func (w *RawWriter) BytesWritten() int64 {
	return w.written
}
